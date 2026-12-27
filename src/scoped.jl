# Scoped connection pooling, typed queries, transactions, savepoints, snapshots,
# safe pre-execution retries, and trim-safe parameter normalization.

# Keep the pool's connection type concrete for native compilation.
const PgConnection = Connection{Statement{PostgresStyle}, PostgresStyle}

"""
    Postgres.sqlstate(err) -> Union{String, Nothing}

The SQLSTATE code of a PostgreSQL error, such as `"23505"`, or `nothing` for other errors.
Looks through a [`StatementNotRun`](@ref Postgres.StatementNotRun) to the error it wraps.
"""
sqlstate(err)::Union{String,Nothing} = (e = _pg_cause(err)) isa API.Error && !isempty(e.code) ? e.code : nothing

"""
    Postgres.constraint_name(err) -> Union{String, Nothing}

The constraint a PostgreSQL error names, or `nothing`. Looks through a
[`StatementNotRun`](@ref Postgres.StatementNotRun).
"""
constraint_name(err)::Union{String,Nothing} = (e = _pg_cause(err)) isa API.Error ? e.constraint : nothing

_pg_cause(err) = err isa StatementNotRun ? err.cause : err

"""
    Postgres.DBPool

A bounded pool of connections to one database, created and bound to the current
task scope by [`with_db_pool`](@ref Postgres.with_db_pool).
"""
mutable struct DBPool
    host::String
    user::String
    password::String
    dbname::String
    port::Int
    application_name::String
    idle_evict_seconds::Float64
    limit::Int
    statement_cache_maxsize::Int
    prefer_ipv4::Bool
    connect_timeout_seconds::Int
    read_timeout_seconds::Int
    time_zone::Union{String,Nothing}
    timeout_settings::Union{String,Nothing}
    timestamps_as_text::Bool
    condition::Threads.Condition
    idle::Vector{Tuple{PgConnection,UInt64}}
    active::IdDict{PgConnection,Int}
    schema_generation::Int
    in_use::Int
    draining::Threads.Atomic{Bool}
    readers::Vector{Task}
end

Base.show(io::IO, pool::DBPool) = print(io, "Postgres.DBPool(limit = ", pool.limit,
                                      ", draining = ", pool.draining[], ")")

const DB_POOL = ScopedValue{DBPool}()
const DB_CONNECTION = ScopedValue{PgConnection}()
const _CONNECTION_OWNER = ScopedValue{Task}()
const QUERY_COUNTER = ScopedValue{Threads.Atomic{Int}}()

"""
    Postgres.with_query_counter(f)

Run `f()` counting the [`query`](@ref Postgres.query), [`queryall`](@ref Postgres.queryall),
and [`execute`](@ref Postgres.execute) calls inside it; read the count with
[`query_count`](@ref Postgres.query_count). A retry counts again.
"""
with_query_counter(f::F) where {F} = @with QUERY_COUNTER => Threads.Atomic{Int}(0) f()

"""
    Postgres.query_count() -> Int

The number of statements run so far inside the current
[`with_query_counter`](@ref Postgres.with_query_counter), or `0` outside one.
"""
query_count() = isassigned(QUERY_COUNTER) ? QUERY_COUNTER[][] : 0
_count_query!() = isassigned(QUERY_COUNTER) && Threads.atomic_add!(QUERY_COUNTER[], 1)

const _LIVE_POOLS = IdDict{DBPool,Nothing}()
const _LIVE_POOLS_LOCK = ReentrantLock()

# Run `f()` holding the pool's lock. `lock(f, ::Threads.Condition)` hands `f` on
# without specializing on it, which Julia's trim verifier cannot resolve.
function _locked(f::F, pool::DBPool) where {F}
    lock(pool.condition)
    try
        return f()
    finally
        unlock(pool.condition)
    end
end

function _register_pool!(pool::DBPool)
    lock(() -> (_LIVE_POOLS[pool] = nothing), _LIVE_POOLS_LOCK)
    return pool
end

"""
    Postgres.with_db_pool(f, host, user, password, dbname, port = 5432; kwargs...)

Run `f()` with a scoped pool of connections to the database, so the
[`query`](@ref Postgres.query), [`queryall`](@ref Postgres.queryall),
[`execute`](@ref Postgres.execute), and [`transaction`](@ref Postgres.transaction) calls
inside it check out connections from the pool automatically. Connections open on first use.
When `f` returns or throws, the pool closes its connections, unless `persist = true` and
`f` returned normally (a server keeps its pool until [`drain!`](@ref Postgres.drain!)).

Keywords:
- `persist = false`: set to `true` to keep the pool open after `f` returns normally.
- `limit = 100`: the most connections open at once. Callers past it wait for one.
- `idle_evict_seconds = 300`: a connection unused this long is closed instead of reused,
  for servers or proxies that drop idle sessions. `0` keeps idle connections.
- `application_name = "Postgres"`: shown in `pg_stat_activity`.
- `statement_cache_maxsize = 1024`: prepared statements each connection keeps. Set it
  above the number of distinct SQL strings the program runs, or hot statements get
  prepared again.
- `prefer_ipv4 = false`: resolve the host to an IPv4 address and connect to that, keeping
  the host name for TLS (SNI). Falls back to the name when it does not resolve.
- `connect_timeout_seconds` and `read_timeout_seconds`: limit a connection attempt
  and each wait for reply data, respectively. Both default to `0` (no limit).
- `time_zone = "UTC"`: the session time zone set on each new connection (`nothing`
  leaves the server default). `TIMESTAMPTZ` values are rendered in it.
- `statement_timeout_ms`, `lock_timeout_ms`, and `idle_in_transaction_session_timeout_ms`:
  PostgreSQL timeouts in milliseconds. The default `nothing` leaves each server
  setting alone. Use `0` to disable a timeout. These apply to new sessions
  before the first statement or transaction.
- `timestamps_as_text = false`: decode `TIMESTAMP` and `TIMESTAMPTZ` columns as `String`
  instead of `Durations.Timestamp{Microsecond}` in untyped results.
"""
function with_db_pool(f::F, host::String, user::String, password::String, dbname::String, port::Int = 5432;
                      persist::Bool = false, limit::Int = 100, idle_evict_seconds::Real = 300.0,
                      application_name::String = "Postgres", statement_cache_maxsize::Int = 1024,
                      prefer_ipv4::Bool = false, time_zone::Union{String,Nothing} = "UTC",
                      connect_timeout_seconds::Int = 0, read_timeout_seconds::Int = 0,
                      statement_timeout_ms::Union{Int,Nothing} = nothing,
                      lock_timeout_ms::Union{Int,Nothing} = nothing,
                      idle_in_transaction_session_timeout_ms::Union{Int,Nothing} = nothing,
                      timestamps_as_text::Bool = false) where {F}
    # The block's queries would otherwise run on the outer pool's connection.
    isassigned(DB_CONNECTION) && throw(ArgumentError(
        "with_db_pool cannot open inside a with_db_connection or transaction block"))
    limit > 0 || throw(ArgumentError("limit must be a positive integer, got $limit"))
    idle_evict_seconds >= 0 ||
        throw(ArgumentError("idle_evict_seconds must be a non-negative number, got $idle_evict_seconds"))
    statement_cache_maxsize > 0 ||
        throw(ArgumentError("statement_cache_maxsize must be a positive integer, got $statement_cache_maxsize"))
    connect_timeout_seconds >= 0 || throw(ArgumentError("connect_timeout_seconds must be non-negative"))
    read_timeout_seconds >= 0 || throw(ArgumentError("read_timeout_seconds must be non-negative"))
    time_zone === nothing || occursin(r"\A[A-Za-z0-9_+\-/:.]+\z", time_zone) ||
        throw(ArgumentError("time_zone must be a time zone name such as \"UTC\" or \"America/Denver\""))
    pool = _register_pool!(DBPool(
        host,
        user,
        password,
        dbname,
        port,
        application_name,
        Float64(idle_evict_seconds),
        limit,
        statement_cache_maxsize,
        prefer_ipv4,
        connect_timeout_seconds,
        read_timeout_seconds,
        time_zone,
        _timeout_settings(statement_timeout_ms, lock_timeout_ms, idle_in_transaction_session_timeout_ms),
        timestamps_as_text,
        Threads.Condition(),
        Tuple{PgConnection,UInt64}[],
        IdDict{PgConnection,Int}(),
        0,
        0,
        Threads.Atomic{Bool}(false),
        Task[],
    ))
    completed = false
    try
        result = @with DB_POOL => pool f()
        completed = true
        return result
    finally
        (!persist || !completed) && drain!(pool)
    end
end

function _get_db_pool()
    isassigned(DB_POOL) || error("No database pool set. Run this inside `with_db_pool`.")
    return DB_POOL[]
end

"""
    Postgres.current_pool() -> DBPool

The pool bound by the enclosing [`with_db_pool`](@ref Postgres.with_db_pool) block.
Throws outside one.
"""
current_pool() = _get_db_pool()

"""
    Postgres.pool_limit() -> Int

The current scoped pool's `limit`.
"""
pool_limit() = _get_db_pool().limit

"""
    Postgres.pool_stats() -> NamedTuple{(:limit, :in_use, :in_pool), Tuple{Int, Int, Int}}

The current scoped pool's `limit`, the slots reserved (including opening and closing connections, `in_use`), and the idle ones kept (`in_pool`).
"""
function pool_stats()
    pool = _get_db_pool()
    return _locked(pool) do
        (limit = pool.limit, in_use = pool.in_use, in_pool = length(pool.idle))
    end
end

# Only fixed setting names and validated integers enter this SQL. Build it
# once per pool, so callers do not have to configure or track checkouts.
function _timeout_settings(stmt, wait, idle)
    stmt === nothing && wait === nothing && idle === nothing && return nothing
    settings = String[]
    for (name, ms) in (("statement_timeout", stmt), ("lock_timeout", wait),
                       ("idle_in_transaction_session_timeout", idle))
        ms === nothing && continue
        0 <= ms <= typemax(Int32) ||
            throw(ArgumentError("$(name)_ms must be between 0 and $(typemax(Int32))"))
        push!(settings, "pg_catalog.set_config('$name', '$ms', false) AS $name")
    end
    return join(settings, ", ")
end

function _configure_session!(conn::PgConnection, pool::DBPool)
    zone = pool.time_zone
    settings = pool.timeout_settings
    zone === nothing && settings === nothing && return
    # Apply all settings in one round trip before BEGIN, so ROLLBACK cannot undo them.
    sql = if settings === nothing
        string("SET TIME ZONE '", zone::String, "'")
    elseif zone === nothing
        "SELECT " * settings
    else
        "SELECT pg_catalog.set_config('TimeZone', '$zone', false), " * settings
    end
    DBInterface.execute(conn, sql)
    return
end

function _connect_pool(pool::DBPool)::PgConnection
    pool.draining[] && error("Database pool is shutting down")
    # Keep the original host for TLS server name indication when dialing an IPv4 address.
    resolved = pool.prefer_ipv4 ? try
        string(Sockets.getaddrinfo(pool.host, Sockets.IPv4))
    catch err
        err isa Sockets.DNSError || rethrow()
        nothing
    end : nothing
    conn = resolved === nothing ? _dial(pool, pool.host, nothing) : _dial(pool, resolved, pool.host)
    try
        _configure_session!(conn, pool)
        if pool.timestamps_as_text
            # TIMESTAMP (1114) and TIMESTAMPTZ (1184) arrive as the server's text.
            conn.type_registry[1114] = API.TypeInfo(String, nothing)
            conn.type_registry[1184] = API.TypeInfo(String, nothing)
        end
        return conn
    catch err
        _close_connection!(conn)
        err isa Exception && !(err isa InterruptException) || rethrow()
        throw(StatementNotRun(err))
    end
end

# Specialize the keyword tuple for each server-name type under juliac.
function _dial(pool::DBPool, host::String, sslservername::S)::PgConnection where {S}
    return DBInterface.connect(
        Connection, host, pool.user, pool.password;
        sslservername, dbname = pool.dbname, port = pool.port,
        application_name = pool.application_name,
        connect_timeout = pool.connect_timeout_seconds,
        read_timeout = pool.read_timeout_seconds,
        statement_cache_maxsize = pool.statement_cache_maxsize,
    )
end

function _close_connection!(conn::PgConnection)
    try
        close(conn)
    catch
        API.abort(conn.socket)
    end
    return nothing
end

# One slot covers a physical session from before dial until close has finished.
# Even a forced checkout must take an idle session out of circulation first.
function _reserve_slot!(pool::DBPool)
    return _locked(pool) do
        while !pool.draining[] && pool.in_use >= pool.limit
            try
                wait(pool.condition)
            catch
                # An interrupted waiter may have consumed the only wake-up.
                pool.in_use < pool.limit && notify(pool.condition; all = false)
                rethrow()
            end
        end
        pool.draining[] && error("Database pool is shutting down")
        pool.in_use += 1
        idle = isempty(pool.idle) ? nothing : pop!(pool.idle)
        return idle, pool.schema_generation
    end
end

function _release_slot!(pool::DBPool)
    pool.in_use -= 1
    notify(pool.condition; all = false)
    return nothing
end

# Socket operations can block. Never hold the pool lock while validating,
# opening, or closing a connection.
function _retire!(pool::DBPool, conn::Union{PgConnection,Nothing})
    try
        conn === nothing || _close_connection!(conn)
    finally
        _locked(pool) do
            _release_slot!(pool)
        end
    end
end

function _acquire_connection(pool::DBPool; forcenew::Bool = false)::PgConnection
    while true
        idle, generation = _reserve_slot!(pool)
        conn = idle === nothing ? nothing : first(idle)
        acquired = false
        try
            if idle !== nothing
                age = (time_ns() - last(idle)) / 1e9
                expired = pool.idle_evict_seconds > 0 && age >= pool.idle_evict_seconds
                if forcenew || expired || !isvalid(conn)
                    _close_connection!(conn)
                    conn = nothing
                end
            end
            conn === nothing && (conn = _connect_pool(pool))
            # Invalidation can race both validation and connection setup.
            acquired = _activate_connection!(pool, conn, generation)
            acquired && return conn
        finally
            acquired || _retire!(pool, conn)
        end
    end
end

function _activate_connection!(pool::DBPool, conn::PgConnection, generation::Int)
    return _locked(pool) do
        pool.draining[] && error("Database pool is shutting down")
        generation == pool.schema_generation || return false
        pool.active[conn] = generation
        return true
    end
end

# The callback may catch a disconnect or leave a raw BEGIN open. Check the
# actual session state on both normal and exceptional returns.
@noinline function _finish_checkout!(pool::DBPool, conn::PgConnection)
    returned = false
    try
        ready = @lock conn.lock isopen(conn.socket) && !conn.in_transaction &&
            !conn.server_in_transaction && conn.socket.ready_status == UInt8('I')
        returned = _locked(pool) do
            generation = pop!(pool.active, conn, -1)
            ready && !pool.draining[] && generation == pool.schema_generation || return false
            push!(pool.idle, (conn, time_ns()))
            _release_slot!(pool)
            return true
        end
    finally
        returned || _retire!(pool, conn)
    end
    return nothing
end

"""
    Postgres.with_db_connection(f; forcenew = false)

Run `f()` on one checked-out connection from the scoped pool, so every statement inside
uses the same session. Nested calls reuse the outer connection. `forcenew = true`
opens a fresh one for an outermost checkout. Only the task that checked out the
connection may use it. Start concurrent tasks in the pool scope, outside this block.
"""
function with_db_connection(f::F; forcenew::Bool = false) where {F}
    if isassigned(DB_CONNECTION)
        _get_db_connection()
        return f()
    end
    pool = _get_db_pool()
    conn = _acquire_connection(pool; forcenew)
    try
        return @with DB_CONNECTION => conn _CONNECTION_OWNER => current_task() f()
    finally
        _finish_checkout!(pool, conn)
    end
end

function _get_db_connection()
    isassigned(DB_CONNECTION) || error("No database connection set. Run this inside `with_db_connection` or `transaction`.")
    _CONNECTION_OWNER[] === current_task() || throw(ArgumentError(
        "a scoped connection belongs to the task that checked it out"))
    return DB_CONNECTION[]
end

"""
    Postgres.current_connection() -> Postgres.Connection

The connection the current [`with_db_connection`](@ref Postgres.with_db_connection) or
scoped [`transaction`](@ref Postgres.transaction) block holds, for driver calls such as
`DBInterface.execute(conn, ...)`. Throws outside one.
"""
current_connection() = _get_db_connection()

"""
    Postgres.drain!(pool::DBPool) -> Int
    Postgres.drain!() -> Int

Close a scoped pool's connections, or every live scoped pool's, and stop it handing out
more. Interrupts outstanding queries by closing their sockets. Returns the number
closed. Runs for every pool when the process exits.
"""
function drain!(dbpool::DBPool)
    idle, active = _locked(dbpool) do
        dbpool.draining[] = true
        checked_out = collect(keys(dbpool.active))
        available = dbpool.idle
        dbpool.idle = Tuple{PgConnection,UInt64}[]
        empty!(dbpool.active)
        notify(dbpool.condition; all = true)
        return available, checked_out
    end
    lock(() -> delete!(_LIVE_POOLS, dbpool), _LIVE_POOLS_LOCK)
    for conn in active
        # The borrower can hold the connection lock while waiting for a
        # reply. Wake it via TCP and let it dispose of TLS/GSS on return.
        transport = conn.socket.transport
        close(transport isa Reseau.TCP.Conn ? transport : transport.tcp)
    end
    for (conn, _) in idle
        _close_connection!(conn)
    end
    return length(idle) + length(active)
end

"""
    Postgres.invalidate_schema!(dbname) -> (pools, closed_idle, retiring_active)

Advance the schema generation for every live scoped pool connected to `dbname`.
Idle sessions are closed immediately because their driver and server-side
prepared statements may describe pre-migration row shapes. Checked-out
sessions are marked stale and closed when released instead of returning to the
pool.
"""
function invalidate_schema!(dbname::AbstractString)
    pools = lock(() -> [pool for pool in keys(_LIVE_POOLS)
                        if pool.dbname == dbname], _LIVE_POOLS_LOCK)
    closed_idle = 0
    retiring_active = 0
    invalidated = 0
    for pool in pools
        idle, active_count = _locked(pool) do
            pool.draining[] && return (nothing, 0)
            pool.schema_generation += 1
            retiring = pool.idle
            pool.idle = Tuple{PgConnection,UInt64}[]
            pool.in_use += length(retiring)
            return retiring, length(pool.active)
        end
        idle === nothing && continue
        for (conn, _) in idle
            _retire!(pool, conn)
        end
        invalidated += 1
        closed_idle += length(idle)
        retiring_active += active_count
    end
    return (pools = invalidated, closed_idle, retiring_active)
end

function drain!()
    pools = lock(() -> collect(keys(_LIVE_POOLS)), _LIVE_POOLS_LOCK)
    closed = 0
    for pool in pools
        closed += drain!(pool)
    end
    return closed
end

function __init__()
    atexit(drain!)
end

const IN_TRANSACTION = ScopedValue{Bool}(false)

"""
    Postgres.in_transaction() -> Bool

Whether the current task is inside a scoped [`transaction`](@ref Postgres.transaction)
(or [`read_snapshot`](@ref Postgres.read_snapshot)).
"""
in_transaction() = IN_TRANSACTION[]

"""
    Postgres.transaction(f; mock = false)

Run `f()` inside one database transaction on a checked-out connection from the scoped
pool: it commits when `f` returns and rolls back when `f` throws. A nested `transaction`
joins the outer one. If the connection fails before the transaction begins, it is retried
once on a fresh connection, unless it started inside [`with_db_connection`](@ref Postgres.with_db_connection),
whose connection the retry would reuse. Statements inside a transaction are never retried.
`mock = true` runs `f()` without a transaction.
"""
function transaction(f::F; mock::Bool = false) where {F}
    return _scoped_transaction(f, mock, "")
end

# DBInterface rolls back one level on failure. Remove extra savepoints first
# so a pinned session cannot retain work from the failed block.
@noinline function _unwind_nested_transactions!(conn::PgConnection, depth::Int)
    try
        while conn.transaction_depth > depth
            rollback(conn)
        end
    catch
        _close_connection!(conn)
    end
    return nothing
end

function _scoped_transaction(f::F, mock::Bool, mode::String) where {F}
    mock && return f()
    if in_transaction()
        _get_db_connection()
        return f()
    end
    return _with_retry() do conn, safe
        DBInterface.transaction(conn; mode) do
            safe[] = false
            depth = conn.transaction_depth
            try
                result = @with IN_TRANSACTION => true f()
                conn.server_in_transaction && conn.transaction_depth == depth ||
                    throw(PostgresInterfaceError("leave the scoped transaction open for Postgres to commit"))
                return result
            catch
                _unwind_nested_transactions!(conn, depth)
                rethrow()
            end
        end
    end
end

"""
    Postgres.read_snapshot(f; mock = false)

Run `f()` in one read-only, repeatable-read transaction on the scoped pool, so every
query in it sees the database as of the same moment. Inside a scoped
[`transaction`](@ref Postgres.transaction), `f()` joins that transaction at its isolation
level instead, because PostgreSQL sets the level before a transaction's first statement.
"""
function read_snapshot(f::F; mock::Bool = false) where {F}
    return _scoped_transaction(f, mock, "ISOLATION LEVEL REPEATABLE READ READ ONLY")
end

const _SAVEPOINT_NAME_RE = r"\A[A-Za-z_][A-Za-z0-9_]{0,62}\z"

"""
    Postgres.savepoint(f, name = nothing)

Run `f()` inside a PostgreSQL `SAVEPOINT` on the current scoped
[`transaction`](@ref Postgres.transaction)'s connection. Release it on success and return
the result. If the block throws or leaves the transaction aborted, roll back the block
and rethrow the error so the caller can continue the outer transaction.

Requires an active scoped transaction. Names may contain 1 to 63 ASCII letters, digits,
or underscores and cannot start with a digit. Nested calls can use the same name.
"""
function savepoint(f::F, name::Union{AbstractString,Nothing} = nothing) where {F}
    in_transaction() || throw(ArgumentError("savepoint must be called inside a transaction"))
    # PostgreSQL restores an older savepoint of the same name on RELEASE.
    label = name === nothing ? "postgres_savepoint" : String(name)
    occursin(_SAVEPOINT_NAME_RE, label) || throw(ArgumentError("invalid savepoint name"))
    sp = "\"" * label * "\""
    conn = _get_db_connection()
    DBInterface.execute(conn, "SAVEPOINT " * sp)
    try
        result = f()
        # RELEASE can itself fail if the block caught a database error.
        DBInterface.execute(conn, "RELEASE SAVEPOINT " * sp)
        return result
    catch err
        isopen(conn) || rethrow()
        try
            DBInterface.execute(conn, "ROLLBACK TO SAVEPOINT " * sp)
            DBInterface.execute(conn, "RELEASE SAVEPOINT " * sp)
        catch recovery_err
            error("savepoint recovery failed after " * error_brief(err) * ", " * error_brief(recovery_err))
        end
        rethrow()
    end
end

"""
    Postgres.SpawnedRead{T}

A read started by [`spawn_read`](@ref Postgres.spawn_read); `fetch` returns its `T` result.
"""
struct SpawnedRead{T}
    task::Union{Task,Nothing}
    result::Any
    failed::Bool
end

@static if VERSION >= v"1.12"
    _wait_nothrow(t::Task) = wait(t; throw = false)
else
    function _wait_nothrow(t::Task)
        try
            wait(t)
        catch e
            e isa TaskFailedException || rethrow()
        end
        return nothing
    end
end

"""
    Postgres.spawn_read(f, T) -> SpawnedRead{T}

Start the read-only `f()` on its own task, so its database round trips overlap the
caller's other queries. `fetch` waits for it and returns its result, which must be a `T`,
or throws the exception `f` threw.

At most half the scoped pool's `limit` of reads run concurrently. Past that limit, and
inside a transaction or a [`with_db_connection`](@ref Postgres.with_db_connection) block
(whose connection runs one statement at a time), `f` finishes before `spawn_read` returns;
`fetch` still returns its result or throws its exception. Inside a transaction,
`spawn_read` itself throws a database error from `f`, because PostgreSQL rejects the rest
of the transaction after one.
"""
function spawn_read(f::F, ::Type{T}) where {F,T}
    if isassigned(DB_CONNECTION)
        _get_db_connection()
    else
        pool = _get_db_pool()
        task = _locked(pool) do
            pool.draining[] && error("Database pool is shutting down")
            # A task cancelled before it starts never reaches its finally block.
            filter!(!istaskdone, pool.readers)
            length(pool.readers) < pool.limit ÷ 2 || return nothing
            reader = @async try
                f()
            finally
                _locked(pool) do
                    filter!(t -> t !== current_task(), pool.readers)
                end
            end
            push!(pool.readers, reader)
            return reader
        end
        task === nothing || return SpawnedRead{T}(task, nothing, false)
    end

    # A cancelled parent must never leave a child operating on a returned
    # connection. Run pinned reads on the owning task, without a hand-off.
    try
        return SpawnedRead{T}(nothing, f(), false)
    catch err
        err isa InterruptException && rethrow()
        if in_transaction()
            sqlstate(err) !== nothing && rethrow()
            conn = _get_db_connection()
            # A bind error can be translated into a client exception.
            failed = @lock conn.lock !isopen(conn.socket) || conn.socket.ready_status == UInt8('E')
            failed && rethrow()
        end
        return SpawnedRead{T}(nothing, err, true)
    end
end

"""
    Postgres.spawn_queryall(T, sql, params = nothing) -> SpawnedRead{Vector{T}}

[`queryall`](@ref Postgres.queryall) as a [`spawn_read`](@ref Postgres.spawn_read):
`fetch` returns the `Vector{T}`.
"""
spawn_queryall(::Type{T}, sql::String, params = nothing) where {T} =
    spawn_read(() -> queryall(T, sql, params), Vector{T})

function Base.fetch(read::SpawnedRead{T}) where {T}
    task = read.task
    if task === nothing
        read.failed && throw(read.result)
        return read.result::T
    end
    _wait_nothrow(task)
    istaskfailed(task) && throw(task.exception)
    return fetch(task)::T
end

"""
    Postgres.StatementNotRun <: Exception

Wrapper indicating that a failure happened before a statement could possibly run on the
server (for example, during session setup or a rejected Bind).
"""
struct StatementNotRun <: Exception
    cause::Exception
end
Base.showerror(io::IO, e::StatementNotRun) = showerror(io, e.cause)

@noinline function _is_connection_error(@nospecialize(err))
    err isa Union{EOFError,Base.IOError,Reseau.TLS.TLSError} && return true
    err isa SystemError && return err.errnum in (Base.Libc.ECONNRESET, Base.Libc.EPIPE)
    err isa API.Error || return false
    return startswith(err.code, "08") || err.code in ("57P01", "57P02", "57P03")
end

# The same codes can be raised by a function or trigger during Execute.
# These codes only identify a rejected binding before BindComplete.
function _rejected_binding(err::API.Error)
    return err.code == "26000" ||
        (err.code == "0A000" && occursin("cached plan must not change result type", err.message))
end

# Each operation owns its own retry flag. An exception from a row constructor
# (even a nested StatementNotRun) cannot authorize replay of the outer SQL.
function _with_retry(f::F) where {F}
    isassigned(DB_CONNECTION) && return f(_get_db_connection(), Ref(false))
    safe = Ref(true)
    for attempt in 1:2
        try
            return with_db_connection(; forcenew = attempt == 2) do
                f(_get_db_connection(), safe)
            end
        catch err
            safe[] && attempt == 1 || rethrow()
            cause = _pg_cause(err)
            _is_connection_error(cause) || (cause isa API.Error && _rejected_binding(cause)) || rethrow()
        end
    end
end

"""
    Postgres.error_brief(e; include_detail = false) -> String

A short, trim-safe description of a database error for logs: the SQLSTATE and
message of a PostgreSQL error, otherwise the message or exception type. At most
1,500 characters.

PostgreSQL `DETAIL` payloads are omitted by default because they frequently quote
raw column values (such as emails, phone numbers, or token digests). Pass
`include_detail = true` when detailed constraint diagnostics are safe to log.
"""
@noinline function error_brief(@nospecialize(e); include_detail::Bool = false)::String
    cause = _pg_cause(e)
    s = if cause isa API.Error
        msg = isempty(cause.code) ? "PG: " * cause.message : "PG " * cause.code * ": " * cause.message
        d = cause.detail
        include_detail && d isa String && !isempty(d) ? msg * " (" * d * ")" : msg
    elseif e isa PostgresInterfaceError
        e.msg
    elseif e isa StatementNotRun
        "statement not run"
    elseif e isa ArgumentError
        m = e.msg
        m isa String ? m : m isa SubString{String} ? String(m) : "invalid argument"
    elseif e isa ErrorException
        m = e.msg
        m isa String ? m : m isa SubString{String} ? String(m) : "error"
    elseif e isa KeyError
        "KeyError: key not found"
    elseif e isa MethodError
        "MethodError"
    elseif e isa TypeError
        "TypeError"
    elseif e isa BoundsError
        "BoundsError"
    else
        # Rendering arbitrary exception payloads is dynamic under --trim.
        String(nameof(typeof(e)))
    end
    return first(s, 1500)
end

# ── trim-safe query-parameter normalization ─────────────────────────────────
# Callers pass params as tuples whose elements are often Union{Nothing,String}.
# Normalize once at this boundary into `Vector{Union{String,Missing}}` so the
# driver call stays statically typed for every parameter shape under `--trim`.

"""
    Postgres.pg_date_string(d::Date) -> String

Format `d` as an ISO-8601 `YYYY-MM-DD` date literal without routing through
`Dates`' dynamic `show` machinery (safe under `juliac --trim=safe`).
"""
pg_date_string(d::Date) = _param(d)

"""
    Postgres.pg_datetime_string(dt::DateTime) -> String
    Postgres.pg_datetime_string(t::Durations.Timestamp{Microsecond}) -> String

Format `dt` or `t` as an ISO-8601 timestamp literal at PostgreSQL's microsecond
resolution without routing through `Dates`' dynamic `show` machinery (safe under
`juliac --trim=safe`).
"""
pg_datetime_string(dt::DateTime) = _param(dt)

function pg_datetime_string(t::Durations.Timestamp{Microsecond})::String
    Dates.year(t) >= 1 || throw(PostgresInterfaceError("BC timestamp parameters are not supported"))
    base = string(_lpad4(Dates.year(t)), '-', _lpad2(Dates.month(t)), '-', _lpad2(Dates.day(t)),
                  'T', _lpad2(Dates.hour(t)), ':', _lpad2(Dates.minute(t)), ':', _lpad2(Dates.second(t)))
    micros = mod(Dates.value(t), 1_000_000)
    micros == 0 && return base
    micros % 1000 == 0 && return string(base, '.', _lpad3(micros ÷ 1000))
    return string(base, '.', lpad(micros, 6, '0'))
end

# Timestamps count from the Unix epoch. Mark them as UTC even when the session
# renders timestamptz in a different time zone.
_timestamp_param(t::Durations.Timestamp{Microsecond}) = string(pg_datetime_string(t), 'Z')

_lpad2(x::Int)::String = x < 10 ? string('0', x) : string(x)
_lpad3(x::Int)::String = x < 10 ? string("00", x) : x < 100 ? string('0', x) : string(x)
_lpad4(x::Int)::String = x < 10 ? string("000", x) : x < 100 ? string("00", x) : x < 1000 ? string('0', x) : string(x)

function _write_pg_quoted_string(io::IOBuffer, value::String)
    write(io, UInt8('"'))
    for b in codeunits(value)
        if b == UInt8('\\') || b == UInt8('"')
            write(io, UInt8('\\'))
        end
        write(io, b)
    end
    write(io, UInt8('"'))
    return nothing
end

# Only strings require quoting. Bare NULL represents a missing element, whereas
# a string containing the word NULL must survive as text.
function _array_param(values::Vector{T})::String where {T}
    io = IOBuffer()
    write(io, UInt8('{'))
    for (i, v) in enumerate(values)
        i > 1 && write(io, UInt8(','))
        if v === nothing || v === missing
            write(io, "NULL")
        elseif v isa String
            _write_pg_quoted_string(io, v)
        elseif v isa Bool
            write(io, v ? "true" : "false")
        elseif v isa Date
            write(io, pg_date_string(v))
        elseif v isa Durations.Timestamp{Microsecond}
            write(io, _timestamp_param(v))
        else
            write(io, _param(v))
        end
    end
    write(io, UInt8('}'))
    return String(take!(io))
end

@noinline function _param_narrowed(@nospecialize(p))::Union{String, Missing}
    p === nothing && return missing
    p === missing && return missing
    p isa String && return p
    p isa SubString{String} && return _param(p)
    p isa Int && return _param(p)
    p isa Int32 && return _param(p)
    p isa Float64 && return _param(p)
    p isa Bool && return _param(p)
    p isa Date && return pg_date_string(p)
    p isa DateTime && return pg_datetime_string(p)
    p isa Durations.Timestamp{Microsecond} && return _timestamp_param(p)
    p isa Vector{UInt8} && return _param(p)
    p isa Vector{String} && return _array_param(p)
    p isa Vector{Union{String,Nothing}} && return _array_param(p)
    p isa Vector{Union{String,Missing}} && return _array_param(p)
    p isa Vector{Int} && return _param(p)
    p isa Vector{Union{Int,Nothing}} && return _array_param(p)
    p isa Vector{Union{Int,Missing}} && return _array_param(p)
    p isa Vector{Int32} && return _param(p)
    p isa Vector{Union{Int32,Nothing}} && return _array_param(p)
    p isa Vector{Union{Int32,Missing}} && return _array_param(p)
    p isa Vector{Float64} && return _param(p)
    p isa Vector{Union{Float64,Nothing}} && return _array_param(p)
    p isa Vector{Union{Float64,Missing}} && return _array_param(p)
    p isa Vector{Bool} && return _array_param(p)
    p isa Vector{Union{Bool,Nothing}} && return _array_param(p)
    p isa Vector{Union{Bool,Missing}} && return _array_param(p)
    p isa Vector{Date} && return _array_param(p)
    p isa Vector{Union{Date,Nothing}} && return _array_param(p)
    p isa Vector{Union{Date,Missing}} && return _array_param(p)
    p isa Vector{DateTime} && return _array_param(p)
    p isa Vector{Union{DateTime,Nothing}} && return _array_param(p)
    p isa Vector{Union{DateTime,Missing}} && return _array_param(p)
    p isa Vector{Durations.Timestamp{Microsecond}} && return _array_param(p)
    p isa Vector{Union{Durations.Timestamp{Microsecond},Nothing}} && return _array_param(p)
    p isa Vector{Union{Durations.Timestamp{Microsecond},Missing}} && return _array_param(p)
    throw(ArgumentError("unsupported query parameter type: pass a String, Int, Int32, Float64, Bool, Date, DateTime, Timestamp{Microsecond}, Vector{UInt8}, or a Vector (optionally nullable) of String, Int, Int32, Float64, Bool, Date, DateTime, or Timestamp{Microsecond}"))
end

# The driver only reads these bindings. Each cached statement has its own buffer.
const _EMPTY_PARAMS = Union{String,Missing}[]

@noinline function _normalize_params(@nospecialize(params))::Vector{Union{String, Missing}}
    params === nothing && return _EMPTY_PARAMS
    params isa Vector{Union{String, Missing}} && return params
    if params isa Tuple
        # `nfields` and `getfield` are builtins, so this loop has no dynamic dispatch
        # under `juliac --trim` for any tuple shape.
        out = Vector{Union{String, Missing}}(undef, nfields(params))
        for i in eachindex(out)
            out[i] = _param_narrowed(getfield(params, i))
        end
        return out
    elseif params isa Vector{Any}
        out = Vector{Union{String, Missing}}(undef, length(params))
        for i in eachindex(params)
            out[i] = _param_narrowed(params[i])
        end
        return out
    end
    throw(ArgumentError("unsupported params shape: pass a tuple or Vector{Any}"))
end

# Parse, Bind and Execute travel together. A lost reply even before BindComplete
# is ambiguous. Only an explicit server rejection proves Execute was skipped.
@noinline function _scoped_bind!(conn::PgConnection, sql::String,
                                 params::Vector{Union{String,Missing}}, safe::Base.RefValue{Bool})
    checkconn(conn)
    safe[] = false
    try
        return exec_sql!(conn, sql, params, conn.debug, true)
    catch err
        if err isa API.Error && _rejected_binding(err) && isopen(conn.socket)
            safe[] = true
            throw(StatementNotRun(err))
        end
        rethrow()
    end
end

function _execute_scoped(::Type{T}, sql::String, @nospecialize(params)) where {T}
    bindings = _normalize_params(params)
    return _with_retry() do conn, safe
        _count_query!()
        @lock conn.lock begin
            e = _scoped_bind!(conn, sql, bindings, safe)
            return decode_result(conn, T, e)
        end
    end
end

"""
    Postgres.query(T, sql, params = nothing) -> Union{T, Nothing}

Run `sql` with `params` (a tuple or `Vector{Any}`) on the scoped pool and decode its row
as a `T`, or return `nothing` when there are no rows. More than one row throws an
`ArgumentError`; use [`queryall`](@ref Postgres.queryall) for multi-row queries.
`nothing` and `missing` parameters are bound as SQL `NULL`. A connection failure during
setup or a rejected stale binding may be retried once on a fresh connection. A lost
reply or decoding error is never retried, even for `SELECT`. No retries occur inside
a transaction or a `with_db_connection` block.
"""
function query(::Type{T}, sql::String, @nospecialize(params = nothing)) where {T}
    T === Any && throw(ArgumentError("query needs a row type; use execute when you don't need the rows"))
    rows = _execute_scoped(Vector{T}, sql, params)
    length(rows) > 1 && throw(ArgumentError(
        "query returned $(length(rows)) rows; use queryall for more than one"))
    return isempty(rows) ? nothing : rows[1]
end

"""
    Postgres.queryall(T, sql, params = nothing) -> Vector{T}

Run `sql` with `params` on the scoped pool, like [`query`](@ref Postgres.query), and
decode every row as a `T`.
"""
function queryall(::Type{T}, sql::String, @nospecialize(params = nothing)) where {T}
    T === Any && throw(ArgumentError("queryall needs a row type; use execute when you don't need the rows"))
    return _execute_scoped(Vector{T}, sql, params)
end

"""
    Postgres.execute(sql, params = nothing)

Run `sql` with `params` on the scoped pool, like [`query`](@ref Postgres.query), for
statements whose rows you do not need.
"""
function execute(sql::String, @nospecialize(params = nothing))
    return _execute_scoped(Any, sql, params)
end
