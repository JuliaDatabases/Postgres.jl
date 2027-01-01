struct ResultRow <: Tables.AbstractRow
    data::Vector{Any}
    names::Vector{Symbol}
    types::Vector{Type}
    lookup::Dict{Symbol, Int}
    rownumber::Int
end

struct Result <: AbstractVector{ResultRow}
    names::Vector{Symbol}
    types::Vector{Type}
    rows::Vector{ResultRow}
    command_tag::Union{Nothing, String}
    rows_affected::Union{Nothing, Int}
end

Base.size(r::Result) = (length(r.rows),)
Base.getindex(r::Result, i::Integer) = r.rows[i]

"""
    Postgres.command_tag(result) -> Union{String, Nothing}

The PostgreSQL command completion tag for the executed statement, e.g.
`"SELECT 5"`, `"INSERT 0 2"`, or `"UPDATE 3"`.
"""
command_tag(r::Result) = r.command_tag

"""
    Postgres.rows_affected(result) -> Union{Int, Nothing}

The number of rows the statement affected (parsed from the command tag), or
`nothing` when the statement doesn't report one.
"""
rows_affected(r::Result) = r.rows_affected

getdata(r::ResultRow) = getfield(r, :data)
getnames(r::ResultRow) = getfield(r, :names)
gettypes(r::ResultRow) = getfield(r, :types)
getlookup(r::ResultRow) = getfield(r, :lookup)
getrownumber(r::ResultRow) = getfield(r, :rownumber)

Tables.columnnames(r::ResultRow) = getnames(r)

function Tables.getcolumn(r::ResultRow, ::Type{T}, i::Int, nm::Symbol) where {T}
    return getdata(r)[i]
end

Tables.getcolumn(r::ResultRow, i::Int) = Tables.getcolumn(r, gettypes(r)[i], i, getnames(r)[i])
Tables.getcolumn(r::ResultRow, nm::Symbol) = Tables.getcolumn(r, getlookup(r)[nm])

Tables.schema(r::Result) = Tables.Schema(r.names, r.types)

function DBInterface.close!(::Result)
    return
end

# parametric on the connection's style so `conn` stays a concrete type — with the
# 2-parameter Connection, a bare `Connection{Statement}` field is a UnionAll, making
# every stmt.conn access (and everything downstream) dynamic under `juliac --trim`
mutable struct Statement{S <: API.AbstractPostgresStyle} <: DBInterface.Statement
    const conn::Connection{Statement{S}, S}
    name::String
    const sql::String
    # The result description of the server statement `name`; replaced
    # whenever the SQL is prepared again, since DDL can change it.
    nfields::Int
    names::Vector{Symbol}
    typeIds::Vector{Int}
    const nparams::Int
    # holds references to params as strings
    const params::Vector{Union{String, Missing}}
    closed::Bool
    cached::Bool
    generation::Int
    last_used::Int
end

DBInterface.getconnection(stmt::Statement) = stmt.conn

# parametric on the connection's style, same rationale as Statement{S}
mutable struct Cursor{S <: API.AbstractPostgresStyle} <: DBInterface.Cursor
    const conn::Connection{Statement{S}, S}
    const portal::String
    const names::Vector{Symbol}
    const typeIds::Vector{Int}
    const types::Vector{Type}
    const lookup::Dict{Symbol, Int}
    const fetchsize::Int
    buffer::Vector{ResultRow}
    index::Int
    done::Bool
    rowcount::Int
    portal_closed::Bool
    owned_statement::Union{Nothing, Statement{S}}
    owns_transaction::Bool
end

Base.IteratorSize(::Type{<:Cursor}) = Base.SizeUnknown()
Base.IteratorEltype(::Type{<:Cursor}) = Base.HasEltype()
Base.eltype(::Type{<:Cursor}) = ResultRow

function Base.show(io::IO, stmt::Statement)
    println(io, "Postgres.Statement:")
    print(io, stmt.sql)
end

function checkstmt(stmt::Statement; carries_begin::Bool=false)
    checkconn(stmt.conn; carries_begin)
    stmt.closed && throw(PostgresInterfaceError("statement has been closed"))
    if stmt.cached
        cached = get(stmt.conn.statements, stmt.sql, nothing)
        if stmt.generation != stmt.conn.generation || cached === nothing ||
           cached.name != stmt.name || cached.generation != stmt.conn.generation
            # The cache entry was evicted, cleared, replaced, or lost on
            # reconnect. Keep this caller handle valid as an independent
            # server statement; do not silently repopulate or overrun the
            # current cache policy.
            reprepare!(stmt)
            stmt.cached = false
        else
            touch_statement!(stmt.conn, cached)
            stmt.last_used = cached.last_used
        end
    elseif stmt.generation != stmt.conn.generation
        reprepare!(stmt)
    end
    stmt.cached || touch_statement!(stmt.conn, stmt)
    return
end

# Prepare the SQL as a new server statement and adopt its description: the
# columns can differ from the last prepare after DDL or a search_path change.
function reprepare!(stmt::Statement)
    conn = stmt.conn
    stmt.name, _, stmt.names, stmt.typeIds = prepare_new(conn, stmt.sql, nothing, conn.debug, false)
    stmt.nfields = length(stmt.names)
    stmt.generation = conn.generation
    return
end

# A changed result type (0A000) or a missing server statement (26000)
# invalidates this name. Prepare again on the next call, never replay this one.
function discard_rejected_statement!(stmt::Statement, err::API.Error)
    err.code in ("0A000", "26000") || return
    conn = stmt.conn
    cached = get(conn.statements, stmt.sql, nothing)
    if cached !== nothing && cached.name == stmt.name
        delete!(conn.statements, stmt.sql)
        cached.closed = true
    end
    stmt.generation = -1 # checkstmt prepares again
    err.code == "26000" && return
    try
        isopen(conn.socket) && API.close_statement(conn.style, conn.socket, stmt.name, conn.debug,
                                                   conn.server_parameters)
    catch
        # the caller is already throwing the server's rejection
    end
    return
end

function statement_handle(stmt::Statement)
    params = Union{String, Missing}[missing for _ = 1:stmt.nparams]
    return Statement{_style_type(stmt.conn)}(
        stmt.conn, stmt.name, stmt.sql, stmt.nfields, stmt.names, stmt.typeIds,
        stmt.nparams, params, false, true, stmt.generation, stmt.last_used)
end

# The statement `name` that the server has just prepared on this connection.
function new_statement(conn::Connection, name::String, sql::String, nparams::Int,
                       names::Vector{Symbol}, typeIds::Vector{Int}, cached::Bool)
    params = Union{String, Missing}[missing for _ = 1:nparams]
    return Statement{_style_type(conn)}(
        conn, name, sql, length(names), names, typeIds,
        nparams, params, false, cached, conn.generation, next_statement_clock!(conn))
end

# A prepare-only request always needs a name, even for an uncached handle.
# For immediate execution only cached statements need a name.
function prepare_new(conn::Connection, sql::String, params, debug::Bool, caching::Bool)
    name = caching || params === nothing ? API.new_statement_name() : ""
    old = caching && length(conn.statements) >= conn.statement_cache_maxsize ? lru_statement(conn) : nothing
    carries_begin = conn.deferred_begin.state == API.BEGIN_PENDING
    try
        API.send_prepare(conn.style, conn.socket, name, sql, params, debug, conn.server_parameters,
                         old === nothing ? nothing : old.name, conn.deferred_begin)
    finally
        carries_begin && note_begin!(conn)
    end
    # CloseComplete is independent of the following Parse. If Parse fails,
    # the old name is already gone, but a failed Close leaves it cached.
    if old !== nothing
        delete!(conn.statements, old.sql)
        old.closed = true
    end
    nparams, names, typeIds = API.readprepared(conn.style, conn.socket, name, debug,
                                               conn.server_parameters; sync=params === nothing)
    return name, nparams, names, typeIds
end

function DBInterface.prepare(conn::Connection, sql::AbstractString; debug::Bool=false)
    sql_str = String(sql)
    @lock conn.lock begin
        checkconn(conn; carries_begin=true)
        # check if we've already prepared this sql before
        cached = get(conn.statements, sql_str, nothing)
        if cached !== nothing
            touch_statement!(conn, cached)
            return statement_handle(cached)
        end
        caching = conn.statement_cache_maxsize > 0
        name, nparams, names, typeIds = prepare_new(conn, sql_str, nothing, debug || conn.debug, caching)
        stmt = new_statement(conn, name, sql_str, nparams, names, typeIds, caching)
        caching || return stmt
        conn.statements[sql_str] = stmt
        return statement_handle(stmt)
    end
end

function DBInterface.close!(stmt::Statement)
    @lock stmt.conn.lock begin
        stmt.closed && return
        abort_unknown_begin!(stmt.conn)
        if !isopen(stmt.conn.socket)
            stmt.closed = true
            return
        end
        # Cached backend statements belong to the connection cache, not to a
        # caller handle. Closing one handle must not invalidate independent
        # handles or remove the cache entry.
        stmt.cached || API.close_statement(stmt.conn.style, stmt.conn.socket, stmt.name, stmt.conn.debug,
                                           stmt.conn.server_parameters)
        stmt.closed = true
    end
    return
end

# Finish the transaction a cursor opened for itself. If the connection died,
# clear the bookkeeping directly rather than trying to COMMIT: leaving
# in_transaction set would make checkconn refuse to reconnect forever, and the
# server-side transaction is already gone with the session.
function finish_cursor_transaction!(conn::Connection)
    if !isopen(conn)
        clear_transaction_state!(conn)
        return
    end
    in_transaction(conn) && commit(conn)
    return
end

# same, for the failure path: roll back rather than commit
function abort_cursor_transaction!(conn::Connection)
    if !isopen(conn)
        clear_transaction_state!(conn)
        return
    end
    in_transaction(conn) && rollback(conn)
    return
end

DBInterface.close!(cursor::Cursor) = close_cursor!(cursor, true)

# `commit=false` rolls back the transaction the cursor opened for itself.
function close_cursor!(cursor::Cursor, commit::Bool)
    owns_transaction = cursor.owns_transaction
    owned_statement = cursor.owned_statement
    cursor.owned_statement = nothing
    closed_cleanly = false
    try
        @lock cursor.conn.lock begin
            # A portal belongs to one session. Even if Close times out, a later
            # close or iteration must never address it on a reconnected socket.
            cursor.portal_closed && return
            cursor.portal_closed = true
            cursor.done = true
            empty!(cursor.buffer)
            abort_unknown_begin!(cursor.conn)
            if isopen(cursor.conn.socket)
                API.writemessages(cursor.conn.socket, cursor.conn.debug, ('C', UInt8('P'), cursor.portal), ('S',))
                API.waitfor(cursor.conn.style, cursor.conn.socket, cursor.conn.debug, '3', 'Z';
                            server_parameters=cursor.conn.server_parameters)
            end
            owned_statement === nothing || DBInterface.close!(owned_statement)
        end
        closed_cleanly = true
    finally
        # take responsibility exactly once: closing an already-closed cursor
        # must not commit whatever transaction the caller has open now
        cursor.owns_transaction = false
        if owns_transaction
            if closed_cleanly && commit
                # a COMMIT failure here means the caller's writes did not land,
                # so it must propagate rather than be swallowed
                finish_cursor_transaction!(cursor.conn)
            else
                try
                    abort_cursor_transaction!(cursor.conn)
                catch
                    # already unwinding; don't mask the original error
                end
            end
        end
        if !closed_cleanly && owned_statement !== nothing && !owned_statement.closed
            try
                DBInterface.close!(owned_statement)
            catch
                # Preserve the portal-close error already in flight.
            end
        end
    end
    return
end
Base.close(cursor::Cursor) = DBInterface.close!(cursor)

_param(x::AbstractString)::String = String(x)
_param(x)::String = string(x)
# PostgreSQL has no half precision type. Float16's shortest text can
# round to a different value in both real and double precision.
_param(x::Float16)::String = string(Float64(x))
# Same text as `string(x)`, whose Dates formatting is not trim-safe.
_param(x::Date)::String = string(string(year(x); pad=4), '-', string(month(x); pad=2), '-', string(day(x); pad=2))
function _param(x::DateTime)::String
    text = string(_param(Date(x)), 'T', string(hour(x); pad=2), ':', string(minute(x); pad=2), ':', string(second(x); pad=2))
    return iszero(millisecond(x)) ? text : string(text, '.', string(millisecond(x); pad=3))
end
function _param(x::Durations.Timestamp)::String
    # PostgreSQL would round finer fractions. Require an exact conversion.
    timestamp = x isa Durations.Timestamp{Dates.Nanosecond} ? convert(API.PGTimestamp, x) : x
    Dates.year(timestamp) >= 1 || throw(PostgresInterfaceError("BC timestamp parameters are not supported"))
    # Timestamp counts from the Unix epoch. Make that UTC meaning explicit
    # for timestamptz; PostgreSQL ignores the zone for timestamp columns.
    return string(timestamp, "Z")
end
_param(x::Missing) = x
_param(::Nothing) = missing
_param(x::AbstractVector{UInt8})::String = string("\\x", bytes2hex(x))
# json/jsonb results are lazy JSON values; bind them (and raw JSONText) as
# their JSON text, not as Julia's display of them.
_param(x::JSON.LazyValue)::String = JSON.parse(x, JSON.JSONText).value
_param(x::JSON.JSONText)::String = x.value
# convert to postgres array literal syntax: { x, y, z }
# strings must be double-quoted and double quotes and backslashes escaped
# missing values are NULL
_aparam(x::AbstractString)::String = string("\"", replace(x, r"([\"\\])" => s"\\\1"), "\"")
# bytea's text representation contains a backslash. Protect it from the
# enclosing array parser before PostgreSQL's bytea parser consumes it.
_aparam(x::AbstractVector{UInt8})::String = _aparam(_param(x))
_aparam(::Missing)::String = "NULL"
_aparam(::Nothing)::String = "NULL"
_aparam(x::Union{Integer, AbstractFloat})::String = _param(x)
_aparam(x::AbstractVector)::String = _param(x) # a nested dimension
# Quote every other element's text: an interval renders with commas and
# spaces ("1 month, 2 days"), and a Symbol can spell NULL or hold braces.
_aparam(x)::String = _aparam(_param(x))
function _param(x::AbstractVector)::String
    io = IOBuffer()
    write(io, '{')
    first_item = true
    for y in x
        if first_item
            first_item = false
        else
            write(io, ", ")
        end
        write(io, _aparam(y))
    end
    write(io, '}')
    return String(take!(io))
end

@noinline param_mismatch(sql, nparams, n) = throw(PostgresInterfaceError("number of parameters provided ($n) does not match number of placeholders ($nparams) in sql: $sql"))

@generated function bind_tuple_params!(dest::Vector{Union{String, Missing}}, params::Tuple{Vararg{Any, N}}) where {N}
    assigns = [:(dest[$i] = _param(params[$i])) for i in 1:N]
    return Expr(:block, assigns..., :(return nothing))
end

function bind_params!(dest::Vector{Union{String, Missing}}, params::Tuple, sql::AbstractString)
    nparams = length(params)
    nparams > length(dest) && param_mismatch(sql, length(dest), nparams)
    nparams == length(dest) || param_mismatch(sql, length(dest), nparams)
    bind_tuple_params!(dest, params)
    return
end

function bind_params!(dest::Vector{Union{String, Missing}}, params, sql::AbstractString)
    nparams = 0
    if params !== nothing
        for p in params
            nparams += 1
            nparams > length(dest) && param_mismatch(sql, length(dest), nparams)
            dest[nparams] = _param(p)
        end
    end
    nparams == length(dest) || param_mismatch(sql, length(dest), nparams)
    return
end

function build_params(params, nparams::Int, sql::AbstractString)
    dest = Union{String, Missing}[missing for _ = 1:nparams]
    bind_params!(dest, params, sql)
    return dest
end

function build_unchecked_params(params::Tuple)
    dest = Vector{Union{String, Missing}}(undef, length(params))
    bind_tuple_params!(dest, params)
    return dest
end

function build_unchecked_params(params)
    dest = Union{String, Missing}[]
    params === nothing && return dest
    for param in params
        push!(dest, _param(param))
    end
    return dest
end

mutable struct RowClosure
    data::Vector{Any}
    types::Vector{Type}
    i::Int
    # per column, the concrete type of the last value checked against `types`;
    # shared by every row of a result or cursor batch
    checked::Vector{Any}
end

# @nospecialize(v): parse_value's return is Any by nature (OID-driven); the value
# lands in a Vector{Any}, so one instance suffices and the applycast call site
# stays statically resolvable under --trim
@inline function (f::RowClosure)(k, @nospecialize(v))
    if v === nothing
        # translate nothing -> missing for Tables.jl; building the Union allocates, so only once
        @inbounds Missing <: f.types[f.i] || (f.types[f.i] = Union{f.types[f.i], Missing})
        @inbounds f.data[f.i] = missing
    else
        # the OID-derived column type is a default; widen the schema whenever
        # the parsed value doesn't fit it (nullable or nested array elements,
        # values from a custom parser), so Tables.schema stays truthful.
        # Widening must be monotone — replacing would let a later row narrow
        # the schema back to a type earlier rows don't satisfy.
        # `isa` against a column type is a runtime subtype check, slow once the
        # type is a Union; a value of the type the column last took passes it
        # again, since widening never narrows.
        T = typeof(v)
        @inbounds if f.checked[f.i] !== T
            @inbounds if !(v isa f.types[f.i])
                @inbounds f.types[f.i] = Union{f.types[f.i], T}
            end
            # a value that is itself a type is the exception: `Int` and
            # `Float64` share `DataType`, but only `Int` isa `Type{Int}`
            @inbounds f.checked[f.i] = v isa Type ? nothing : T
        end
        @inbounds f.data[f.i] = v
    end
    f.i += 1
    return
end

function makeresult(e::API.Exec)
    names, typeIds = e.names, e.typeIds
    types = Type[API.juliatype(x -> x, i, e.type_registry) for i in typeIds]
    lookup = Dict(x => i for (i, x) in enumerate(names))
    rows = ResultRow[]
    # one closure for every row, pointed at each row's data in turn
    closure = RowClosure(Any[], types, 1, Any[nothing for _ in types])
    # parse_value copies text before a value leaves it, so no row keeps a
    # reference to its message's bytes and one buffer can carry them all
    StructUtils.applyeach(e.style, API.ReusedRowBuffer() do i, row
        data = Vector{Any}(undef, length(names))
        closure.data = data
        closure.i = 1
        StructUtils.applyeach(e.style, closure, row)
        push!(rows, ResultRow(data, names, types, lookup, i))
    end, e)
    return Result(names, types, rows, e.command_tag[], e.rows_affected[])
end

# The result as a `T`: rows for `Any`, a list for an array type, otherwise the only row.
@inline decode(::Type{T}, e::API.Exec) where {T} =
    T === Any ? makeresult(e) :
    StructUtils.arraylike(T) ? StructUtils.make(T, e, e.style) :
    only(StructUtils.make(Vector{T}, e, e.style))

# The caller holds the connection lock. A failed statement or row conversion
# also drains through ReadyForQuery, whose transaction status is authoritative.
@inline function decode_result(conn::Connection, ::Type{T}, e::API.Exec) where {T}
    try
        return decode(T, e)
    finally
        conn.server_in_transaction = API.in_transaction_status(e.tx_status[])
    end
end

function read_portal_batch!(cursor::Cursor)
    conn = cursor.conn
    rows = ResultRow[]
    checked = Any[nothing for _ in cursor.types]
    error_msg = nothing
    consumer_error = nothing
    copy_in_statement = false
    copy_out_statement = false
    done = false
    try
        while true
            mt, len = API.readheader(conn.socket, conn.debug)
            if mt == UInt8('D')
                cursor.rowcount += 1
                if consumer_error === nothing
                    row = API.DataRow(API.readbody(conn.socket, len), cursor.names, cursor.typeIds, conn.type_registry)
                    try
                        data = Vector{Any}(undef, length(cursor.names))
                        StructUtils.applyeach(conn.style, RowClosure(data, cursor.types, 1, checked), row)
                        push!(rows, ResultRow(data, cursor.names, cursor.types, cursor.lookup, cursor.rowcount))
                    catch err
                        # Drain through ReadyForQuery before rethrowing.
                        # A custom parser can throw nothing.
                        consumer_error = Some{Any}(err)
                    end
                else
                    API.skipbytes!(conn.socket, len)
                end
            elseif mt == UInt8('s')
                API.skipbytes!(conn.socket, len)
                done = false
            elseif mt == UInt8('C')
                API.skipbytes!(conn.socket, len)
                done = true
            elseif mt == UInt8('G')
                # CopyInResponse: a COPY ... FROM STDIN statement was used with
                # a cursor. Abort the copy with CopyFail so the stream returns
                # to ready instead of deadlocking; a clear error is thrown
                # below. A fresh Sync must follow: the one sent with
                # Bind/Execute was ignored during copy-in mode.
                API.skipbytes!(conn.socket, len)
                copy_in_statement = true
                API.writemessages(conn.socket, conn.debug, ('f', "COPY FROM STDIN is not supported via cursor"), ('S',))
            elseif mt == UInt8('H') || mt == UInt8('d') || mt == UInt8('c')
                # CopyOutResponse/CopyData/CopyDone: drain the copy-out stream
                mt == UInt8('H') && (copy_out_statement = true)
                API.skipbytes!(conn.socket, len)
            elseif mt == UInt8('N')
                notice = API.noticeResponse(len, conn.socket)
                API.notice_callback(conn.style, notice)
            elseif mt == UInt8('A')
                notification = API.notificationResponse(len, conn.socket)
                API.notification_callback(conn.style, notification)
            elseif mt == UInt8('S')
                API.parameterStatus!(conn.server_parameters, len, conn.socket)
            elseif mt == UInt8('E')
                error_msg = API.errorResponse(len, conn.socket, conn.debug)
            elseif mt == UInt8('Z')
                status = API.read_ready_status(conn.socket, len)
                conn.server_in_transaction = API.in_transaction_status(status)
                break
            else
                API.skipbytes!(conn.socket, len)
            end
        end
    catch
        # bailed mid-stream: the connection must never be reused
        close(conn.socket)
        error_msg === nothing || throw(error_msg)
        rethrow()
    end
    # same precedence as the execute path: for copy-in the server error is
    # just the CopyFail artifact; for copy-out a server error is a genuine
    # mid-stream failure and wins over the misuse error
    if copy_in_statement
        cursor.done = true
        throw(PostgresInterfaceError("COPY ... FROM STDIN is not supported via cursor; use Postgres.copy_from"))
    end
    if copy_out_statement
        cursor.done = true
        error_msg === nothing || throw(error_msg)
        throw(PostgresInterfaceError("COPY ... TO STDOUT is not supported via cursor; use Postgres.copy_to"))
    end
    error_msg === nothing || throw(error_msg)
    consumer_error === nothing || throw(something(consumer_error))
    cursor.buffer = rows
    cursor.index = 1
    cursor.done = done
    return
end

function fetch_portal!(cursor::Cursor)
    conn = cursor.conn
    try
        @lock conn.lock begin
            checkconn(conn)
            API.writemessages(conn.socket, conn.debug, ('E', cursor.portal, Int32(cursor.fetchsize)), ('S',))
            read_portal_batch!(cursor)
        end
    catch
        # The failed batch's rows are gone, and a server error also leaves the
        # transaction aborted. End the cursor, as a failed first batch does, so
        # reading on cannot skip those rows and the connection does not stay
        # stuck in the cursor's aborted transaction.
        try
            close_cursor!(cursor, false)
        catch
            # keep the batch error, which is the one the caller needs
        end
        rethrow()
    end
    return
end

# After the last row, close the cursor: its own transaction would otherwise stay
# open and take in every later statement on the connection, uncommitted.
finish!(cursor::Cursor) = (DBInterface.close!(cursor); nothing)

function Base.iterate(cursor::Cursor, state=nothing)
    cursor.done && cursor.index > length(cursor.buffer) && return finish!(cursor)
    if cursor.index > length(cursor.buffer)
        fetch_portal!(cursor)
        cursor.index > length(cursor.buffer) && cursor.done && return finish!(cursor)
    end
    row = cursor.buffer[cursor.index]
    cursor.index += 1
    return row, nothing
end

# Bind `params` to a prepared statement and send it. The caller holds the
# connection's lock. None of this depends on the result type, so it is kept out
# of `DBInterface.execute`, which is compiled once for every result type.
@noinline function exec_prepared!(stmt::Statement, params, debug::Bool)
    # check that connection/statement are ok
    checkstmt(stmt; carries_begin=true)
    conn = stmt.conn
    carries_begin = false
    return try
        bind_params!(stmt.params, params, stmt.sql)
        # only now: converting a parameter can itself use the connection
        carries_begin = conn.deferred_begin.state == API.BEGIN_PENDING
        API.exec(conn.style, conn.socket, stmt.name, stmt.params,
                 stmt.names, stmt.typeIds, conn.type_registry,
                 debug, 0, conn.server_parameters, conn.deferred_begin)
    catch err
        # a refused BEGIN says nothing about the statement behind it
        err isa API.Error && conn.deferred_begin.state != API.BEGIN_FAILED && discard_rejected_statement!(stmt, err)
        rethrow()
    finally
        carries_begin && note_begin!(conn)
        # Bound strings can contain credentials or personal data. The
        # vector must be cleared even if local parameter validation or
        # the server Bind fails.
        fill!(stmt.params, missing)
    end
end

# The caller holds the connection lock. On a hit bind directly into the
# statement's parameter buffer. A miss uses the same segment as unnamed SQL.
@noinline function exec_sql!(conn::Connection, sql::String, params, debug::Bool, prepare::Bool)
    caching = prepare && conn.statement_cache_maxsize > 0
    if caching
        cached = get(conn.statements, sql, nothing)
        cached === nothing || return exec_prepared!(cached, params, debug)
    end
    values = build_unchecked_params(params)
    name, nparams, names, typeIds = prepare_new(conn, sql, values, debug, caching)
    # The server keeps a statement it has parsed, even when binding or running
    # it then fails.
    stmt = caching ? new_statement(conn, name, sql, nparams, names, typeIds, true) : nothing
    stmt === nothing || (conn.statements[sql] = stmt)
    return try
        API.read_bind_result(conn.style, conn.socket, names, typeIds, conn.type_registry, debug,
                             conn.server_parameters)
    catch err
        stmt !== nothing && err isa API.Error && handle_bind_error!(stmt, length(values), err)
        rethrow()
    end
end

# Only interpret these codes while waiting for BindComplete. A function
# called by Execute can raise the same error about an unrelated statement.
function handle_bind_error!(stmt::Statement, supplied::Int, err::API.Error)
    err.code == "08P01" && supplied != stmt.nparams && param_mismatch(stmt.sql, stmt.nparams, supplied)
    discard_rejected_statement!(stmt, err)
    return
end

function DBInterface.execute(stmt::Statement, params=nothing, ::Type{T}=Any; debug::Bool=false) where {T}
    style = stmt.conn.style
    actual_debug = debug || stmt.conn.debug
    log_enabled = API.query_logging_enabled(style)
    start_ns = log_enabled ? time_ns() : 0
    result = nothing
    try
        @lock stmt.conn.lock begin
            e = exec_prepared!(stmt, params, actual_debug)
            result = decode_result(stmt.conn, T, e)
        end
        log_enabled && query_log_safely(style, :execute, (sql=stmt.sql, params=params, duration_ns=time_ns() - start_ns, success=true))
        return result
    catch err
        log_enabled && query_log_safely(style, :execute, (sql=stmt.sql, params=params, duration_ns=time_ns() - start_ns, success=false, error=err))
        rethrow()
    end
end

"""
    DBInterface.execute(conn::Postgres.Connection, sql, params=nothing, T=Any; prepare=false)

Run `sql` once with `params`, in one round trip to the server.

With `prepare=true`, run it as one of the connection's cached prepared
statements. A cache miss prepares and executes the statement in the same
round trip. On a hit the server reuses the prepared statement. Behind a
transaction-mode pooler this needs the pooler to track
prepared statements, as `DBInterface.prepare` does. When the connection has no
statement cache (`statement_cache_maxsize=0`), it has no effect.

On a miss the server checks the parameter count, so a mismatch aborts an
open transaction. On a hit the driver checks the count locally. Execution
is never retried automatically.
"""
function DBInterface.execute(conn::Connection, sql::AbstractString, params=nothing, ::Type{T}=Any;
                             debug::Bool=false, prepare::Bool=false) where {T}
    sql_str = String(sql)
    style = conn.style
    actual_debug = debug || conn.debug
    log_enabled = API.query_logging_enabled(style)
    start_ns = log_enabled ? time_ns() : 0
    result = nothing
    try
        @lock conn.lock begin
            checkconn(conn; carries_begin=true)
            e = exec_sql!(conn, sql_str, params, actual_debug, prepare)
            result = decode_result(conn, T, e)
        end
        log_enabled && query_log_safely(style, :execute, (sql=sql_str, params=params, duration_ns=time_ns() - start_ns, success=true))
        return result
    catch err
        log_enabled && query_log_safely(style, :execute, (sql=sql_str, params=params, duration_ns=time_ns() - start_ns, success=false, error=err))
        rethrow()
    end
end

"""
    Postgres.execute_script(conn, sql) -> Vector{String}

Run `sql`, which may hold several `;`-separated statements, as one simple-query
message, like libpq's `PQexec`. Returns the command tag of each statement, e.g.
`["CREATE TABLE", "ALTER TABLE"]`; result rows and `COPY ... TO STDOUT` output
are discarded, so use `DBInterface.execute` for queries and
[`copy_to`](@ref Postgres.copy_to) for COPY output.

The statements run in one implicit transaction unless `sql` contains its own
transaction control, so commands that refuse to run inside a transaction block
(`VACUUM`, `CREATE INDEX CONCURRENTLY`, ...) must be sent alone. On an error
PostgreSQL skips the remaining statements and the error is thrown; the
connection stays usable. The simple-query protocol has no parameters: use
[`escape_literal`](@ref Postgres.escape_literal) or `DBInterface.execute` for
values.

A `COPY ... FROM STDIN` in a script is aborted, which fails the script like
any other error (inside an explicit `BEGIN` the transaction is left failed
until `ROLLBACK`); use [`copy_from`](@ref Postgres.copy_from) to load data.
"""
function execute_script(conn::Connection, sql::AbstractString; debug::Bool=false)
    sql_str = String(sql)
    style = conn.style
    log_enabled = API.query_logging_enabled(style)
    start_ns = log_enabled ? time_ns() : 0
    tags = String[]
    try
        @lock conn.lock begin
            checkconn(conn)
            status_ref = Ref{UInt8}(UInt8('I'))
            try
                tags = API.exec_script(style, conn.socket, sql_str, debug || conn.debug,
                                       status_ref, conn.server_parameters)
            finally
                # as in execute_simple: a failed statement still drained to
                # ReadyForQuery and its status is authoritative
                conn.server_in_transaction = API.in_transaction_status(status_ref[])
            end
        end
        log_enabled && query_log_safely(style, :execute_script, (sql=sql_str, duration_ns=time_ns() - start_ns, success=true))
        return tags
    catch err
        log_enabled && query_log_safely(style, :execute_script, (sql=sql_str, duration_ns=time_ns() - start_ns, success=false, error=err))
        rethrow()
    end
end

# Only native values in ordinary owned columns may be converted ahead of the
# server. Custom indexing/conversion can have observable per-row side effects.
function batch_parameter_type(::Type{T}) where {T}
    T <: Union{Missing, Nothing, Bool, Int8, Int16, Int32, Int64, Int128,
               UInt8, UInt16, UInt32, UInt64, UInt128, Float16, Float32, Float64,
               String, SubString{String}, Dates.Date, Dates.DateTime, Dates.Time,
               UUID, API.PGTimestamp, Durations.Timestamp{Dates.Nanosecond},
               API.PGDecimal} && return true
    T <: Vector && return batch_parameter_type(eltype(T))
    T isa Union && return all(batch_parameter_type, Base.uniontypes(T))
    return false
end

function batch_columns(stmt::Statement, params)
    params isa Union{Tuple, NamedTuple, Vector} || return nothing
    columns = params isa NamedTuple ? values(params) : params
    isempty(columns) && return nothing
    length(columns) == stmt.nparams || return nothing
    all(x -> x isa Vector && batch_parameter_type(eltype(x)), columns) || return nothing
    nrows = length(first(columns))
    nrows > 1 || return nothing
    all(x -> length(x) == nrows, columns) || return nothing
    return columns
end

function flush_batch!(stmt::Statement, buf::IOBuffer, count::Int)
    conn = stmt.conn
    API._write_message_to_buffer(buf, conn.debug, ('S',))
    status, server_error = API.exec_batch(conn.style, conn.socket, take!(buf), count,
                                         conn.server_parameters, conn.debug)
    conn.server_in_transaction = API.in_transaction_status(status)
    server_error === nothing || throw(server_error)
    return nothing
end

function execute_batch!(stmt::Statement, columns, row::Int, nrows::Int)
    @lock stmt.conn.lock begin
        checkstmt(stmt)
        buf = IOBuffer()
        count = 0
        complete_bytes = 0
        try
            while row <= nrows && count < 64
                try
                    bind_params!(stmt.params, DBInterface.LazyIndex(columns, row), stmt.sql)
                    API._write_message_to_buffer(buf, stmt.conn.debug,
                        ('B', "", stmt.name, Int16(0), API.bind_param_count(stmt.nparams), API.Params(stmt.params), Int16(0)))
                    API._write_message_to_buffer(buf, stmt.conn.debug, ('E', "", Int32(0)))
                finally
                    fill!(stmt.params, missing)
                end
                complete_bytes = position(buf)
                count += 1
                row += 1
                # End the group at 64 KiB; the row that crosses it still goes whole.
                complete_bytes >= 65536 && break
            end
        catch
            # Send the rows already encoded before reporting a conversion
            # error: as in serial execution, their server error wins.
            truncate(buf, complete_bytes)
            seekend(buf)
            count > 0 && flush_batch!(stmt, buf, count)
            rethrow()
        end
        flush_batch!(stmt, buf, count)
        return row
    end
end

function DBInterface.executemany(stmt::Statement, params)
    conn = stmt.conn
    columns = batch_columns(stmt, params)
    # Custom styles can observe per-row callbacks and query logs; keep them serial.
    if columns === nothing || !(conn.style isa API.PostgresStyle) || conn.debug || stmt.nfields != 0
        return invoke(DBInterface.executemany, Tuple{DBInterface.Statement, Any}, stmt, params)
    end
    nrows = length(first(columns))
    DBInterface.transaction(conn) do
        result = DBInterface.execute(stmt, DBInterface.LazyIndex(columns, 1))
        tag = command_tag(result)
        # Use prepared metadata and the actual command tag, not a SQL lexer.
        # GSS wrap/unwrap share one security context and stay on the serial path.
        pipeline = tag !== nothing &&
            first(split(tag; limit=2)) in ("INSERT", "UPDATE", "DELETE", "MERGE") &&
            !(@lock conn.lock conn.socket.transport isa API.GSSConn)
        if pipeline
            row = 2
            while row <= nrows
                row = execute_batch!(stmt, columns, row, nrows)
            end
        else
            for row in 2:nrows
                DBInterface.close!(DBInterface.execute(stmt, DBInterface.LazyIndex(columns, row)))
            end
        end
    end
    return nothing
end

# Keep the statement lifetime explicit on every supported DBInterface version,
# including versions whose generic connection overload does not close it.
function DBInterface.executemany(conn::Connection, sql::AbstractString, params)
    stmt = DBInterface.prepare(conn, sql)
    try
        return DBInterface.executemany(stmt, params)
    finally
        DBInterface.close!(stmt)
    end
end

function DBInterface.executemultiple(conn::Connection, sql::AbstractString, params)
    stmt = DBInterface.prepare(conn, sql)
    try
        return DBInterface.executemultiple(stmt, params)
    finally
        DBInterface.close!(stmt)
    end
end

function cursor(stmt::Statement, params=nothing; fetchsize::Integer=1000,
                owns_transaction::Bool=false, owns_statement::Bool=false)
    conn = stmt.conn
    started_here = false
    if !owns_transaction
        already_in_tx = @lock conn.lock (conn.in_transaction || conn.server_in_transaction)
        if !already_in_tx
            start_transaction(conn)
            owns_transaction = true
            started_here = true
        end
    end
    try
        @lock conn.lock begin
            checkstmt(stmt)
            try
                bind_params!(stmt.params, params, stmt.sql)
                portal = string(UUIDs.uuid4())
                types = Type[API.juliatype(x -> x, i, conn.type_registry) for i in stmt.typeIds]
                lookup = Dict(x => i for (i, x) in enumerate(stmt.names))
                owned_stmt = owns_statement ? stmt : nothing
                cursor = Cursor{_style_type(conn)}(conn, portal, stmt.names,
                    stmt.typeIds, types, lookup, max(1, Int(fetchsize)),
                    ResultRow[], 1, false, 0, false, owned_stmt,
                    owns_transaction)
                API.writemessages(conn.socket, conn.debug, ('B', portal, stmt.name, Int16(0), API.bind_param_count(length(stmt.params)), API.Params(stmt.params), Int16(0)), ('E', portal, Int32(cursor.fetchsize)), ('S',))
                read_portal_batch!(cursor)
                return cursor
            catch err
                err isa API.Error && discard_rejected_statement!(stmt, err)
                rethrow()
            finally
                fill!(stmt.params, missing)
            end
        end
    catch
        if started_here
            try
                abort_cursor_transaction!(conn)
            catch
            end
        end
        rethrow()
    end
end

"""
    Postgres.cursor(conn, sql, params=nothing; fetchsize=1000) -> Cursor
    Postgres.cursor(stmt, params=nothing; fetchsize=1000) -> Cursor

Execute a query and stream its result rows in batches of `fetchsize` instead
of materializing them all at once. The returned cursor iterates rows and closes
itself after the last one; close a cursor you stop reading early with
`DBInterface.close!(cursor)`. A cursor requires a transaction: one is started
(and committed on close) if the connection isn't already in one, and until then
every statement on the connection runs inside it. If reading a batch fails, the
cursor closes itself and rolls back the transaction it started.
"""
function cursor(conn::Connection, sql::AbstractString, params=nothing; fetchsize::Integer=1000, debug::Bool=false)
    owns_transaction = false
    stmt = nothing
    # a transaction opened with raw SQL counts as "already in one": the server
    # status sees it even though the client flag doesn't, and owning it here
    # would mean committing the caller's transaction on cursor close
    already_in_tx = @lock conn.lock (conn.in_transaction || conn.server_in_transaction)
    already_in_tx || (start_transaction(conn); owns_transaction = true)
    try
        stmt = DBInterface.prepare(conn, sql; debug=debug)
        return cursor(stmt, params; fetchsize=fetchsize, owns_transaction=owns_transaction,
                      owns_statement=true)
    catch
        if stmt !== nothing && !stmt.closed
            try
                DBInterface.close!(stmt)
            catch
            end
        end
        # Don't leave the transaction we started dangling on a failed cursor;
        # if the connection died, clear the state directly (a ROLLBACK can't be
        # delivered, and leaving it set would block reconnect forever)
        if owns_transaction
            try
                abort_cursor_transaction!(conn)
            catch
                # already unwinding; don't mask the original error
            end
        end
        rethrow()
    end
end
