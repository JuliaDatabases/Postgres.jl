# Statements in a group share a single Sync. Bound the messages still to
# be sent when the server starts replying, so a large reply cannot block
# both sides while the client is writing the next statement.
const MAX_BATCH_WRITE_BYTES = 16 * 1024

mutable struct BatchStatement{S <: API.AbstractPostgresStyle}
    const sql::String
    const params::Vector{Union{String, Missing}}
    name::String # its name on the server; "" runs it as the unnamed statement
    parses::Bool # false when the server already has a statement called `name`
    replaces::Union{Nothing, Statement{S}} # the cached statement to close first
    names::Vector{Symbol}
    typeIds::Vector{Int}
    reply::Union{Nothing, API.BufferedReply}

    BatchStatement{S}(sql::String, params::Vector{Union{String, Missing}}) where {S <: API.AbstractPostgresStyle} =
        new{S}(sql, params, "", true, nothing, Symbol[], Int[], nothing)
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

Use statements that can run together in one transaction. Leave transaction control
to the caller. Large batches may take several round trips within that transaction.
A server error rolls back the batch or aborts the enclosing transaction. `run!` and
every `fetch` of a failed batch throw its error. A decoding error affects only that
`fetch` and does not undo writes. `COPY FROM STDIN` and `COPY TO STDOUT` close the
connection.

The server can hold back every reply until the last statement is done, so a connection's
`read_timeout` has to leave time for the whole batch.

With `prepare=true` statements that fit in the cache run as cached prepared statements, as in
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
Base.isopen(batch::Batch) = @lock batch.conn.lock !batch.ran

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
        foreach(statement -> empty!(statement.params), batch.statements)
        empty!(batch.statements)
    end
    return
end

# Without the parameters, which can hold credentials or personal data.
function Base.show(io::IO, batch::Batch)
    count, ran = @lock batch.conn.lock (length(batch.statements), batch.ran)
    print(io, "Postgres.Batch(", count, " statements, ", ran ? "run" : "not run", ")")
end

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
    statement = BatchStatement{S}(sql_str, values)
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
        reply = something(statement.reply)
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
            isopen(conn.socket) || (conn.server_in_transaction = false)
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
    batch.prepare && conn.statement_cache_maxsize > 0 && name_statements!(conn, statements)
    # Each Sync can commit. Keep multiple groups together and pin the
    # backend across a separate Describe and Bind on a transaction pooler.
    multiple = length(statements) == 1 ? separate_bind(only(statements)) :
               sum(write_bytes, statements) > MAX_BATCH_WRITE_BYTES
    if multiple && !conn.in_transaction && !conn.server_in_transaction
        transaction(_ -> write_and_read!(batch), conn)
    else
        write_and_read!(batch)
    end
    return
end

# Include the five-byte message headers and count Sync even for a partial
# group. Bind, Execute and Sync have 13, 10 and 5 fixed bytes respectively.
bind_bytes(statement::BatchStatement) =
    28 + sizeof(statement.name) + API.msgsizeof(API.Params(statement.params))

function write_bytes(statement::BatchStatement)
    bytes = bind_bytes(statement)
    old = statement.replaces
    old === nothing || (bytes += 7 + sizeof(old.name)) # Close
    if statement.parses
        bytes += 9 + sizeof(statement.name) + sizeof(statement.sql) # Parse
        bytes += 7 + sizeof(statement.name) # Describe
    end
    return bytes
end

# Even a single statement can deadlock when a large RowDescription or
# notice precedes a large Bind. PostgreSQL consumes each complete message
# before replying to it, so send a large Bind on its own with Execute/Sync.
separate_bind(statement::BatchStatement) =
    statement.parses && 7 + sizeof(statement.name) + bind_bytes(statement) > MAX_BATCH_WRITE_BYTES

function write_and_read!(batch::Batch)
    statements = batch.statements
    start = 1
    while start <= length(statements)
        stop = start
        bytes = write_bytes(statements[start])
        while stop < length(statements) && (bytes += write_bytes(statements[stop + 1])) <= MAX_BATCH_WRITE_BYTES
            stop += 1
        end
        if start == stop && separate_bind(statements[start])
            write_and_read!(batch, start:stop, true)
        end
        write_and_read!(batch, start:stop, false)
        start = stop + 1
    end
    return
end

function write_and_read!(batch::Batch, range::UnitRange{Int}, describe_only::Bool)
    conn, statements = batch.conn, batch.statements
    buf = IOBuffer()
    for i in range
        write_statement!(buf, statements[i], conn.debug, describe_only)
    end
    API._write_message_to_buffer(buf, conn.debug, ('S',))
    reading = first(range)
    socket = conn.socket
    socket.ready_status = 0 # only a new ReadyForQuery permits reuse
    try
        API.write_all(socket, take!(buf))
        for i in range
            reading = i
            read_statement!(conn, statements[i], describe_only)
        end
        _, len = API.read_expected(conn.style, socket, conn.debug, 'Z'; conn.server_parameters)
        API.read_ready_status(socket, len)
    catch err
        # A protocol or callback failure can itself be an API.Error. Only
        # a drained ErrorResponse leaves a usable connection.
        socket.ready_status == 0 && close(socket)
        failed = statements[reading]
        stmt = isempty(failed.name) ? nothing : get(conn.statements, failed.sql, nothing)
        if stmt !== nothing && err isa API.Error && isopen(socket)
            nparams = length(failed.params)
            err.code == "08P01" && nparams != stmt.nparams && param_mismatch(stmt.sql, stmt.nparams, nparams)
            discard_rejected_statement!(stmt, err)
        end
        rethrow()
    finally
        conn.server_in_transaction = isopen(socket) && API.in_transaction_status(socket.ready_status)
    end
    return
end

# Reserve existing names across the whole batch, even when it needs several
# writes. Change the cache only as the server acknowledges Close and Parse.
function name_statements!(conn::Connection, statements)
    names = Dict{String, String}()
    for statement in statements
        cached = get(conn.statements, statement.sql, nothing)
        cached === nothing && continue
        nparams = length(statement.params)
        cached.nparams == nparams || param_mismatch(cached.sql, cached.nparams, nparams)
        names[statement.sql] = cached.name
    end
    free = conn.statement_cache_maxsize - length(conn.statements)
    victims = nothing
    for statement in statements
        name = get(names, statement.sql, nothing)
        if name !== nothing
            statement.name = name
            statement.parses = false
        elseif length(names) < conn.statement_cache_maxsize
            if free > 0
                free -= 1
            else
                if victims === nothing
                    victims = [s for s in values(conn.statements) if !haskey(names, s.sql)]
                    sort!(victims; by=s -> s.last_used, rev=true)
                end
                statement.replaces = pop!(victims)
            end
            statement.name = names[statement.sql] = API.new_statement_name()
        end
    end
    return
end

function write_statement!(buf::IOBuffer, statement::BatchStatement, debug::Bool, describe_only::Bool)
    old, name = statement.replaces, statement.name
    old === nothing || API._write_message_to_buffer(buf, debug, ('C', UInt8('S'), old.name))
    if statement.parses
        API._write_message_to_buffer(buf, debug, ('P', name, statement.sql, Int16(0)))
        API._write_message_to_buffer(buf, debug, ('D', UInt8('S'), name))
    end
    describe_only && return
    nparams = API.bind_param_count(length(statement.params))
    API._write_message_to_buffer(buf, debug,
        ('B', "", name, Int16(0), nparams, API.Params(statement.params), Int16(0)))
    API._write_message_to_buffer(buf, debug, ('E', "", Int32(0)))
    return
end

function read_statement!(conn::Connection, statement::BatchStatement, describe_only::Bool)
    style, socket, debug, parameters = conn.style, conn.socket, conn.debug, conn.server_parameters
    old = statement.replaces
    if old !== nothing
        API.read_empty(style, socket, debug, '3', "invalid CloseComplete length from server", parameters)
        delete!(conn.statements, old.sql)
        old.closed = true
        statement.replaces = nothing
    end
    if statement.parses
        nparams, names, typeIds = API.readprepared(style, socket, statement.name, debug, parameters)
        statement.names, statement.typeIds = names, typeIds
        isempty(statement.name) || (conn.statements[statement.sql] =
            new_statement(conn, statement.name, statement.sql, nparams, names, typeIds, true))
        statement.parses = false
    elseif !isempty(statement.name)
        cached = conn.statements[statement.sql]
        touch_statement!(conn, cached)
        statement.names, statement.typeIds = cached.names, cached.typeIds
    end
    describe_only && return
    API.read_empty(style, socket, debug, '2', "invalid BindComplete length from server", parameters)
    statement.reply = API.read_reply(style, socket, debug, parameters)
    return
end
