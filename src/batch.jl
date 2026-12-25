# Several statements in one round trip. Their messages go out in one write that ends in
# Sync, and the server answers them in order. A statement's rows stay as the server sent
# them until `fetch` decodes them, so a batch can mix result types, and a row that cannot
# be decoded does not disturb the replies after it.

# The most bytes of messages sent before their replies are read. The server stops reading
# once it has more to say than the connection can hold, and this much still fits in the
# buffers on the way to it.
const MAX_BATCH_WRITE_BYTES = 16 * 1024

mutable struct BatchStatement{S <: API.AbstractPostgresStyle}
    const sql::String
    const params::Vector{Union{String, Missing}}
    name::String # its name on the server; "" runs it as the unnamed statement
    parses::Bool # false when the server already has a statement called `name`
    replaces::Union{Nothing, Statement{S}} # the cached statement to close first
    names::Vector{Symbol}
    typeIds::Vector{Int}
    reply::Vector{UInt8} # rows and command tag, as the server sent them
end

"""
    Postgres.Batch(conn; prepare=false)

Statements to run together in one round trip to the server. Add each one with
[`queue!`](@ref Postgres.queue!), and `fetch` what that returns:

    batch = Postgres.Batch(conn)
    user = Postgres.queue!(batch, "SELECT * FROM users WHERE id = \\\$1", (7,))
    orders = Postgres.queue!(batch, "SELECT * FROM orders WHERE user_id = \\\$1", (7,), Vector{Order})
    fetch(user)   # sends both statements and waits for both results
    fetch(orders) # is already here

Nothing is sent until the first `fetch` or a call to [`run!`](@ref Postgres.run!). The
statements then run one after another, in the order they were added.

A batch succeeds or fails as a whole. Outside a transaction it is one of its own, so an
error undoes every statement in it. Inside a transaction an error aborts that transaction,
as it does for a single statement. `run!` and every `fetch` of a failed batch throw its
error. `COPY` cannot run in a batch, and closes the connection.

The server can hold back every reply until the last statement is done, so a connection's
`read_timeout` has to leave time for the whole batch.

With `prepare=true` the statements run as cached prepared statements, as in
[`DBInterface.execute`](@ref DBInterface.execute(::Postgres.Connection, ::AbstractString)).
"""
mutable struct Batch{S <: API.AbstractPostgresStyle}
    const conn::Connection{Statement{S}, S}
    const prepare::Bool
    const statements::Vector{BatchStatement{S}}
    ran::Bool
    error::Any # what a failed run threw, otherwise nothing
end

Batch(conn::Connection{Statement{S}, S}; prepare::Bool=false) where {S <: API.AbstractPostgresStyle} =
    Batch{S}(conn, prepare, BatchStatement{S}[], false, nothing)

"Whether a [`Batch`](@ref Postgres.Batch) still takes statements: it has neither run nor been closed."
Base.isopen(batch::Batch) = !batch.ran

"""
    close(batch::Postgres.Batch)

Drop a [`Batch`](@ref Postgres.Batch) that has not run. Its statements are never sent, and
`run!` and `fetch` throw. A batch that has run keeps its results.
"""
function Base.close(batch::Batch)
    @lock batch.conn.lock begin
        batch.ran && return
        batch.ran = true
        batch.error = PostgresInterfaceError("the batch was closed before it ran")
        empty!(batch.statements)
    end
    return
end

# Without the parameters, which can hold credentials or personal data.
Base.show(io::IO, batch::Batch) =
    print(io, "Postgres.Batch(", length(batch.statements), " statements, ", batch.ran ? "run" : "not run", ")")

"""
    Postgres.BatchResult{T}

One statement's result in a [`Batch`](@ref Postgres.Batch). `fetch` returns it as a `T`.
"""
struct BatchResult{T, S <: API.AbstractPostgresStyle}
    batch::Batch{S}
    statement::BatchStatement{S}
end

Base.show(io::IO, result::BatchResult{T}) where {T} =
    print(io, "Postgres.BatchResult{", T, "}(", repr(result.statement.sql), ")")

"""
    Postgres.queue!(batch, sql, params=nothing, T=Any) -> Postgres.BatchResult{T}

Add a statement to a [`Batch`](@ref Postgres.Batch) that has not run yet. `fetch` on the
result runs the batch if it still has to, and returns what
`DBInterface.execute(conn, sql, params, T)` would.
"""
function queue!(batch::Batch{S}, sql::AbstractString, params=nothing, ::Type{T}=Any) where {S, T}
    sql_str = String(sql)
    # Find out now, before other statements of the batch have been sent.
    occursin('\0', sql_str) && throw(PostgresInterfaceError("PostgreSQL protocol strings cannot contain a NUL byte"))
    values = build_unchecked_params(params)
    API.bind_param_count(length(values))
    statement = BatchStatement{S}(sql_str, values, "", true, nothing, Symbol[], Int[], UInt8[])
    @lock batch.conn.lock begin
        batch.ran && throw(ArgumentError("this batch has already run; start a new one"))
        push!(batch.statements, statement)
    end
    return BatchResult{T, S}(batch, statement)
end

function Base.fetch(result::BatchResult{T}) where {T}
    run!(result.batch)
    conn, statement = result.batch.conn, result.statement
    @lock conn.lock begin
        reply = API.BufferedConn(conn.socket, statement.reply)
        return decode(T, API.Exec(conn.style, reply, statement.names, statement.typeIds, conn.type_registry,
                                  conn.server_parameters, conn.debug))
    end
end

"""
    Postgres.run!(batch) -> batch

Send the statements of a [`Batch`](@ref Postgres.Batch) and wait for all of them. A batch
runs once: calling this again returns at once, or throws the error of a batch that failed.
"""
function run!(batch::Batch)
    conn = batch.conn
    log_enabled = API.query_logging_enabled(conn.style)
    start_ns = log_enabled ? time_ns() : 0
    @lock conn.lock begin
        if batch.ran
            err = batch.error
            err === nothing || throw(err)
            return batch
        end
        batch.ran = true
        try
            isempty(batch.statements) || run_statements!(batch)
        catch err
            batch.error = err
            rethrow()
        finally
            log_enabled && log_batch(batch, time_ns() - start_ns)
            foreach(statement -> empty!(statement.params), batch.statements)
        end
    end
    return batch
end

# One event for each statement, each with the time that the whole batch took.
function log_batch(batch::Batch, duration_ns)
    style, err = batch.conn.style, batch.error
    for statement in batch.statements
        sql, params = statement.sql, copy(statement.params)
        if err === nothing
            query_log_safely(style, :batch, (sql=sql, params=params, duration_ns=duration_ns, success=true))
        else
            query_log_safely(style, :batch, (sql=sql, params=params, duration_ns=duration_ns, success=false, error=err))
        end
    end
    return
end

function run_statements!(batch::Batch)
    conn, statements = batch.conn, batch.statements
    checkconn(conn)
    if batch.prepare
        for statement in statements
            cached = get(conn.statements, statement.sql, nothing)
            nparams = length(statement.params)
            cached === nothing || cached.nparams == nparams || param_mismatch(cached.sql, cached.nparams, nparams)
        end
    end
    # Each write ends in its own Sync, so several only succeed or fail as one inside a
    # transaction.
    if conn.in_transaction || conn.server_in_transaction || length(statements) == 1 ||
       sum(write_bytes, statements) <= MAX_BATCH_WRITE_BYTES
        write_and_read!(batch)
    else
        transaction(_ -> write_and_read!(batch), conn)
    end
    return
end

# At least the bytes that `write_statement!` writes.
write_bytes(statement::BatchStatement) =
    256 + sizeof(statement.sql) + API.msgsizeof(API.Params(statement.params))

function write_and_read!(batch::Batch)
    statements = batch.statements
    start = 1
    while start <= length(statements)
        stop = start
        bytes = write_bytes(statements[start])
        while stop < length(statements) && (bytes += write_bytes(statements[stop + 1])) <= MAX_BATCH_WRITE_BYTES
            stop += 1
        end
        write_and_read!(batch, start:stop)
        start = stop + 1
    end
    return
end

function write_and_read!(batch::Batch, range::UnitRange{Int})
    conn, statements = batch.conn, batch.statements
    if batch.prepare && conn.statement_cache_maxsize > 0
        name_statements!(conn, @view(statements[range]))
    end
    buf = IOBuffer()
    for i in range
        write_statement!(buf, statements[i], conn.debug)
    end
    API._write_message_to_buffer(buf, conn.debug, ('S',))
    reading = first(range)
    try
        API.write_all(conn.socket, take!(buf))
        for i in range
            reading = i
            read_statement!(conn, statements[i])
        end
        _, len = API.read_expected(conn.style, conn.socket, conn.debug, 'Z'; conn.server_parameters)
        API.read_ready_status(conn.socket, len)
    catch err
        # The server skipped the rest, so the statements they were to replace are still there.
        for i in range
            kept = statements[i].replaces
            kept === nothing || (conn.statements[kept.sql] = kept; kept.closed = false)
        end
        # Replies are unread, unless the server's own error ended them.
        err isa API.Error || close(conn.socket)
        failed = statements[reading]
        stmt = isempty(failed.name) ? nothing : get(conn.statements, failed.sql, nothing)
        if stmt !== nothing && err isa API.Error
            nparams = length(failed.params)
            err.code == "08P01" && nparams != stmt.nparams && param_mismatch(stmt.sql, stmt.nparams, nparams)
            discard_rejected_statement!(stmt, err)
        end
        rethrow()
    finally
        # An open socket is at ReadyForQuery, also after a server error.
        isopen(conn.socket) && (conn.server_in_transaction = API.in_transaction_status(conn.socket.ready_status))
    end
    return
end

# Decide which server statement each one of a write runs as. A statement that is new to the
# connection gets a name and a place in the cache, as long as the write leaves one free.
function name_statements!(conn::Connection, statements)
    clock = conn.statement_clock
    added = Dict{String, String}() # the names of new statements, by their SQL
    for statement in statements
        cached = get(conn.statements, statement.sql, nothing)
        cached === nothing || touch_statement!(conn, cached)
    end
    for statement in statements
        cached = get(conn.statements, statement.sql, nothing)
        name = cached === nothing ? get(added, statement.sql, nothing) : cached.name
        if name !== nothing
            statement.name = name
            statement.parses = false
            continue
        end
        if length(conn.statements) + length(added) >= conn.statement_cache_maxsize
            isempty(conn.statements) && continue
            old = lru_statement(conn)
            old.last_used > clock && continue # this write runs it
            delete!(conn.statements, old.sql)
            old.closed = true
            statement.replaces = old
        end
        statement.name = added[statement.sql] = API.new_statement_name()
    end
    return
end

function write_statement!(buf::IOBuffer, statement::BatchStatement, debug::Bool)
    old, name = statement.replaces, statement.name
    old === nothing || API._write_message_to_buffer(buf, debug, ('C', UInt8('S'), old.name))
    if statement.parses
        API._write_message_to_buffer(buf, debug, ('P', name, statement.sql, Int16(0)))
        API._write_message_to_buffer(buf, debug, ('D', UInt8('S'), name))
    end
    nparams = API.bind_param_count(length(statement.params))
    API._write_message_to_buffer(buf, debug,
        ('B', "", name, Int16(0), nparams, API.Params(statement.params), Int16(0)))
    API._write_message_to_buffer(buf, debug, ('E', "", Int32(0)))
    return
end

function read_statement!(conn::Connection, statement::BatchStatement)
    style, socket, debug, parameters = conn.style, conn.socket, conn.debug, conn.server_parameters
    if statement.replaces !== nothing
        API.read_empty(style, socket, debug, '3', "invalid CloseComplete length from server", parameters)
        statement.replaces = nothing
    end
    if statement.parses
        nparams, names, typeIds = API.readprepared(style, socket, statement.name, debug, parameters)
        statement.names, statement.typeIds = names, typeIds
        isempty(statement.name) || (conn.statements[statement.sql] =
            new_statement(conn, statement.name, statement.sql, nparams, names, typeIds, true))
    else
        cached = conn.statements[statement.sql]
        statement.names, statement.typeIds = cached.names, cached.typeIds
    end
    API.read_empty(style, socket, debug, '2', "invalid BindComplete length from server", parameters)
    statement.reply = API.read_reply(style, socket, debug, parameters)
    return
end
