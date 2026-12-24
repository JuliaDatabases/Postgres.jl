# Scoped connection pooling, typed queries, transactions, savepoints, snapshots,
# safe pre-execution retries, and trim-safe parameter normalization.

# The concrete connection and statement types, so pool code stays statically typed.
const PgConnection = Connection{Statement{PostgresStyle}, PostgresStyle}
const PgStatement = Statement{PostgresStyle}

"""
    Postgres.sqlstate(err) -> Union{String, Nothing}

The SQLSTATE code of a PostgreSQL error, such as `"23505"`, or `nothing` for other errors.
Looks through a [`StatementNotRun`](@ref Postgres.StatementNotRun) to the error it wraps.
"""
sqlstate(err)::Union{String,Nothing} = (e = _pg_cause(err)) isa API.Error ? e.code : nothing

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
    time_zone::Union{String,Nothing}
    timeout_settings::Union{String,Nothing}
    timestamps_as_text::Bool
    condition::Threads.Condition
    idle::Vector{PgConnection}
    active::IdDict{PgConnection,Nothing}
    schema_generation::Int
    connection_generations::IdDict{PgConnection,Int}
    in_use::Int
    draining::Threads.Atomic{Bool}
end

const DB_POOL = ScopedValue{DBPool}()
const DB_CONNECTION = ScopedValue{PgConnection}()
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
- `persist = false`: keep the pool open after `f` returns normally.
- `limit = 100`: the most connections open at once. Callers past it wait for one.
- `idle_evict_seconds = 300`: a connection unused this long is closed instead of reused,
  for servers or proxies that drop idle sessions. `0` keeps idle connections.
- `application_name = "Postgres"`: shown in `pg_stat_activity`.
- `statement_cache_maxsize = 1024`: prepared statements each connection keeps. Set it
  above the number of distinct SQL strings the program runs, or hot statements get
  prepared again.
- `prefer_ipv4 = false`: resolve the host to an IPv4 address and connect to that, keeping
  the host name for TLS (SNI). Falls back to the name when it does not resolve.
- `time_zone = "UTC"`: the session time zone set on each new connection (`nothing`
  leaves the server default). `TIMESTAMPTZ` values are rendered in it.
- `statement_timeout_ms`, `lock_timeout_ms`, and `idle_in_transaction_session_timeout_ms`:
  PostgreSQL timeouts in milliseconds. The default `nothing` leaves each server
  setting alone. Use `0` to disable a timeout. These apply to new sessions
  before the first statement or transaction.
- `timestamps_as_text = false`: decode `TIMESTAMP` and `TIMESTAMPTZ` columns as `String`
  instead of `DateTime`, for programs that parse them themselves.
"""
function with_db_pool(f::F, host::String, user::String, password::String, dbname::String, port::Int = 5432;
                      persist::Bool = false, limit::Int = 100, idle_evict_seconds::Real = 300.0,
                      application_name::String = "Postgres", statement_cache_maxsize::Int = 1024,
                      prefer_ipv4::Bool = false, time_zone::Union{String,Nothing} = "UTC",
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
    time_zone === nothing || occursin(r"^[A-Za-z0-9_+\-/:.]+$", time_zone) ||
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
        time_zone,
        _timeout_settings(statement_timeout_ms, lock_timeout_ms, idle_in_transaction_session_timeout_ms),
        timestamps_as_text,
        Threads.Condition(),
        PgConnection[],
        IdDict{PgConnection,Nothing}(),
        0,
        IdDict{PgConnection,Int}(),
        0,
        Threads.Atomic{Bool}(false),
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

The current scoped pool's `limit`, the connections checked out (`in_use`), and the idle ones kept (`in_pool`).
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
    if settings === nothing
        zone === nothing || DBInterface.execute(conn, string("SET TIME ZONE '", zone, "'"))
        return
    end
    # Apply all settings in the same round trip, before a transaction can
    # roll them back or a snapshot can restrict what statements may run.
    prefix = zone === nothing ? "SELECT " : "SELECT pg_catalog.set_config('TimeZone', '$zone', false), "
    try
        DBInterface.execute(conn, string(prefix, settings))
    catch e
        # No user statement has reached this connection yet.
        e isa Exception ? throw(StatementNotRun(e)) : rethrow()
    end
    return
end

function _connect_pool(pool::DBPool)::PgConnection
    pool.draining[] && error("Database pool is shutting down")
    # With `prefer_ipv4`, resolve with libc and dial the IPv4 address, keeping TLS
    # SNI on the host name (some hosted databases route by SNI). On hosts with an
    # unreliable IPv6 route or resolver, libc and IPv4 work consistently. Falls back
    # to the host name when resolution fails (it is already an IP, or a local name).
    resolved = pool.prefer_ipv4 ? try
        string(Sockets.getaddrinfo(pool.host, Sockets.IPv4))
    catch
        nothing
    end : nothing
    # Two typed dial calls (not one with a Union-typed sslservername kwarg,
    # whose NamedTuple is then built via runtime apply_type — dynamic under --trim).
    conn = resolved === nothing ?
        _dial_no_sni(pool, pool.host) : _dial_with_sni(pool, resolved, pool.host)
    try
        _configure_session!(conn, pool)
        if pool.timestamps_as_text
            # TIMESTAMP (1114) and TIMESTAMPTZ (1184) arrive as the server's text.
            conn.type_registry[1114] = API.TypeInfo(String, nothing)
            conn.type_registry[1184] = API.TypeInfo(String, nothing)
        end
        return conn
    catch
        _close_connection!(conn)
        rethrow()
    end
end

function _dial_with_sni(pool::DBPool, host::String, sslservername::String)::PgConnection
    return DBInterface.connect(
        Connection,
        host,
        pool.user,
        pool.password;
        sslservername,
        dbname = pool.dbname,
        port = pool.port,
        application_name = pool.application_name,
        statement_cache_maxsize = pool.statement_cache_maxsize,
    )::PgConnection
end

function _dial_no_sni(pool::DBPool, host::String)::PgConnection
    return DBInterface.connect(
        Connection,
        host,
        pool.user,
        pool.password;
        dbname = pool.dbname,
        port = pool.port,
        application_name = pool.application_name,
        statement_cache_maxsize = pool.statement_cache_maxsize,
    )::PgConnection
end

# A server or proxy can reap idle connections, which may still look open locally.
# `idle_evict_seconds` closes them first; keep it longer than a normal gap between
# requests so statement caches survive routine pauses. 0 relies entirely on the
# first-use retry policy.
const _LAST_RELEASED = Dict{UInt,Float64}()
const _LAST_RELEASED_LOCK = ReentrantLock()

function _mark_released!(conn::PgConnection)
    lock(() -> (_LAST_RELEASED[objectid(conn)] = time()), _LAST_RELEASED_LOCK)
    return nothing
end
_idle_seconds(conn::PgConnection) =
    time() - lock(() -> get(_LAST_RELEASED, objectid(conn), time()), _LAST_RELEASED_LOCK)

function _close_connection!(conn::PgConnection)
    try
        close(conn)
    catch e
        @debug "failed to close database connection" exception = e
    end
    lock(() -> delete!(_LAST_RELEASED, objectid(conn)), _LAST_RELEASED_LOCK)
    return false
end

# Checkout validity: open, not stuck inside a transaction a previous occupant
# abandoned (reusing such a connection surfaces as protocol desyncs —
# "unexpected message type: E" — on unrelated later requests), and not idle
# past `idle_evict_seconds`. NOTE: probing the socket buffer here
# (bytesavailable) blocks on the TLS layer and livelocks the pool — don't.
# Invalid connections are closed outside the pool lock and replaced.
function _connection_ready(pool::DBPool, conn::PgConnection)
    isopen(conn) || return false
    (pool.idle_evict_seconds > 0 && _idle_seconds(conn) > pool.idle_evict_seconds) && return false
    _locked(pool) do
        get(pool.connection_generations, conn, -1) == pool.schema_generation
    end || return false
    return !_in_transaction(conn)
end

# The server's flag also catches a transaction a raw `BEGIN` opened.
_in_transaction(conn::PgConnection) = try
    conn.in_transaction || conn.server_in_transaction
catch
    true
end

# Reserve one of the bounded checkout slots and optionally take an idle client.
# A forced-fresh checkout discards one idle client when available; otherwise a
# pool full of idle clients could open limit + 1 physical PostgreSQL sessions.
function _reserve_slot!(pool::DBPool; forcenew::Bool = false)
    lock(pool.condition)
    try
        while !pool.draining[] && pool.in_use >= pool.limit
            wait(pool.condition)
        end
        pool.draining[] && error("Database pool is shutting down")
        pool.in_use += 1
        conn = isempty(pool.idle) ? nothing : pop!(pool.idle)
        return forcenew ? (nothing, conn) : (conn, nothing)
    finally
        unlock(pool.condition)
    end
end

function _take_idle(pool::DBPool)
    return _locked(pool) do
        pool.draining[] && return (nothing, false)
        return (isempty(pool.idle) ? nothing : pop!(pool.idle), true)
    end
end

function _activate_connection!(pool::DBPool, conn::PgConnection)
    return _locked(pool) do
        pool.draining[] && return false
        generation = get(pool.connection_generations, conn, pool.schema_generation)
        generation == pool.schema_generation || return false
        pool.connection_generations[conn] = generation
        pool.active[conn] = nothing
        return true
    end
end

function _forget_connection!(pool::DBPool, conn::PgConnection)
    _locked(pool) do
        delete!(pool.connection_generations, conn)
    end
    return nothing
end

function _release_slot!(pool::DBPool)
    _locked(pool) do
        pool.in_use > 0 || error("Cannot release a database slot when none are checked out")
        pool.in_use -= 1
        notify(pool.condition; all = false)
    end
    return nothing
end

# Never close a TLS/Postgres socket while holding `condition`: close can wait
# on network teardown, and doing that under the lock stalls every checkout.
function _acquire_connection(dbpool::DBPool; forcenew::Bool = false)::PgConnection
    dbpool.draining[] && error("Database pool is shutting down")
    conn, discarded = _reserve_slot!(dbpool; forcenew)
    if discarded !== nothing
        _forget_connection!(dbpool, discarded)
        _close_connection!(discarded)
    end
    try
        if !forcenew
            while conn !== nothing
                if _connection_ready(dbpool, conn) && !dbpool.draining[]
                    _activate_connection!(dbpool, conn) && return conn
                end
                _forget_connection!(dbpool, conn)
                _close_connection!(conn)
                conn, allowed = _take_idle(dbpool)
                allowed || error("Database pool is shutting down")
            end
        end
        conn = _connect_pool(dbpool)
        if !_activate_connection!(dbpool, conn)
            _close_connection!(conn)
            error("Database pool is shutting down")
        end
        return conn
    catch
        _release_slot!(dbpool)
        rethrow()
    end
end

function _release_connection!(pool::DBPool, conn::Union{PgConnection,Nothing})
    return_to_pool = false
    _locked(pool) do
        pool.in_use > 0 || error("Cannot release a database connection when none are checked out")
        pool.in_use -= 1
        conn === nothing || delete!(pool.active, conn)
        if conn !== nothing
            current_schema = get(pool.connection_generations, conn, -1) == pool.schema_generation
            if !pool.draining[] && current_schema
                push!(pool.idle, conn)
                return_to_pool = true
            else
                delete!(pool.connection_generations, conn)
            end
        end
        notify(pool.condition; all = false)
    end
    return_to_pool || (conn === nothing || _close_connection!(conn))
    return nothing
end

# Remove a broken connection from the pool's books and free its slot. The
# socket is closed outside the pool lock because TLS teardown can block on the
# network.
function _discard_connection!(pool::DBPool, conn::PgConnection)
    _locked(pool) do
        pool.in_use > 0 || error("Cannot release a database connection when none are checked out")
        pool.in_use -= 1
        delete!(pool.active, conn)
        delete!(pool.connection_generations, conn)
        notify(pool.condition; all = false)
    end
    _close_connection!(conn)
    return nothing
end

# Decide whether a checked-out connection is safe to pool again after `f` threw.
# A server-reported SQL error (unique violation, validation trigger RAISE, permission
# failure) leaves the protocol synced: the driver parsed ErrorResponse and consumed
# through ReadyForQuery before throwing. Transport failures, protocol desyncs,
# stale-session errors, and result-decode errors are discarded.
function _reusable_after_error(conn::PgConnection, @nospecialize(e))
    cause = e isa StatementNotRun ? e.cause : e
    (_is_connection_error(cause) || _is_stale_session_error(cause)) && return false
    _is_result_decode_error(cause) && return false
    return try
        isopen(conn) && !_in_transaction(conn)
    catch
        false
    end
end

# Share checkout cleanup across callbacks. Only the body of a checkout
# needs to specialize on the user function's type.
@noinline function _finish_checkout!(pool::DBPool, conn::PgConnection, reusable::Bool)
    if reusable
        pool.draining[] || _mark_released!(conn)
        _release_connection!(pool, conn)
    else
        _discard_connection!(pool, conn)
    end
end

"""
    Postgres.with_db_connection(f; forcenew = false)

Run `f()` on one checked-out connection from the scoped pool, so every statement inside
uses the same session. Nested calls reuse the outer connection. `forcenew = true` opens
a fresh one. A task started inside the block inherits the connection: finish it before
the block ends, or its statements run on a connection the pool has lent to someone else.
"""
function with_db_connection(f::F; forcenew::Bool = false) where {F}
    isassigned(DB_CONNECTION) && return f()
    pool = _get_db_pool()
    conn = _acquire_connection(pool; forcenew)
    reusable = true
    try
        result = @with DB_CONNECTION => conn f()
        # A transaction `f` opened with raw SQL and left open would keep its locks
        # while the connection sat idle in the pool.
        reusable = !_in_transaction(conn)
        return result
    catch e
        reusable = _reusable_after_error(conn, e)
        rethrow()
    finally
        _finish_checkout!(pool, conn, reusable)
    end
end

function _get_db_connection()
    isassigned(DB_CONNECTION) || error("No database connection set. Run this inside `with_db_connection` or `transaction`.")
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
more. Returns the number closed. Runs for every pool when the process exits.
"""
function drain!(dbpool::DBPool)
    connections = PgConnection[]
    _locked(dbpool) do
        dbpool.draining[] = true
        append!(connections, dbpool.idle)
        append!(connections, keys(dbpool.active))
        empty!(dbpool.idle)
        empty!(dbpool.active)
        empty!(dbpool.connection_generations)
        notify(dbpool.condition; all = true)
    end
    for conn in connections
        _close_connection!(conn)
    end
    lock(() -> delete!(_LIVE_POOLS, dbpool), _LIVE_POOLS_LOCK)
    return length(connections)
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
        connections = PgConnection[]
        # The count comes back as the block's value: a variable assigned inside the
        # block would be boxed, which a trimmed program cannot compile.
        active_count = _locked(pool) do
            pool.draining[] && return -1
            pool.schema_generation += 1
            append!(connections, pool.idle)
            empty!(pool.idle)
            foreach(conn -> delete!(pool.connection_generations, conn), connections)
            return length(pool.active)
        end
        active_count < 0 && continue
        for conn in connections
            _close_connection!(conn)
        end
        invalidated += 1
        closed_idle += length(connections)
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
    (IN_TRANSACTION[] || mock) && return f()
    for attempt in 1:2
        begun = Ref(false)
        try
            return @with IN_TRANSACTION => true begin
                with_db_connection(; forcenew = attempt == 2) do
                    DBInterface.transaction(_get_db_connection()) do
                        begun[] = true
                        return f()
                    end
                end
            end
        catch e
            # A connection failure during session setup or BEGIN leaves the
            # body untouched. Retry once on a fresh connection, unless the
            # caller holds a connection that the retry would have to reuse.
            cause = _pg_cause(e)
            retryable = attempt == 1 && !begun[] && !isassigned(DB_CONNECTION) &&
                (_is_connection_error(cause) || _is_stale_session_error(cause))
            retryable || rethrow()
        end
    end
    error("transaction retry loop exited without returning or throwing")
end

"""
    Postgres.read_snapshot(f; mock = false)

Run `f()` in one read-only, repeatable-read transaction on the scoped pool, so every
query in it sees the database as of the same moment. Inside a scoped
[`transaction`](@ref Postgres.transaction), `f()` joins that transaction at its isolation
level instead, because PostgreSQL sets the level before a transaction's first statement.
"""
function read_snapshot(f::F; mock::Bool = false) where {F}
    (IN_TRANSACTION[] || mock) && return f()
    return transaction() do
        execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        return f()
    end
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
    task::Task
end

# Reads `spawn_read` is running concurrently, across all requests.
const _CONCURRENT_READS = Threads.Atomic{Int}(0)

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
    if !isassigned(DB_CONNECTION)
        # Before taking a slot: outside a pool this throws, and the slot would never return.
        limit = pool_limit()
        if Threads.atomic_add!(_CONCURRENT_READS, 1) < limit ÷ 2
            return SpawnedRead{T}(@async try
                f()
            finally
                Threads.atomic_sub!(_CONCURRENT_READS, 1)
            end)
        end
        Threads.atomic_sub!(_CONCURRENT_READS, 1)
    end
    read = SpawnedRead{T}(@async f())
    _wait_nothrow(read.task)
    # After a database error PostgreSQL rejects every later statement of the transaction,
    # so report this error now rather than let the caller's next statement fail in its place.
    if IN_TRANSACTION[] && istaskfailed(read.task)
        e = read.task.exception
        sqlstate(e) === nothing || throw(e)
    end
    return read
end

"""
    Postgres.spawn_queryall(T, sql, params = nothing) -> SpawnedRead{Vector{T}}

[`queryall`](@ref Postgres.queryall) as a [`spawn_read`](@ref Postgres.spawn_read):
`fetch` returns the `Vector{T}`.
"""
spawn_queryall(::Type{T}, sql::String, params = nothing) where {T} =
    spawn_read(() -> queryall(T, sql, params), Vector{T})

function Base.fetch(read::SpawnedRead{T}) where {T}
    _wait_nothrow(read.task)
    # The read's own exception, not a TaskFailedException, decides the error response.
    istaskfailed(read.task) && throw(read.task.exception)
    return fetch(read.task)::T
end

# ── Retry policy ─────────────────────────────────────────────────────────────
# Servers and connection poolers can silently kill idle connections; the death
# surfaces on the NEXT use as a TLS read failure / reset / EOF. Checkout catches
# closed sockets, but a socket can look open and still be dead server-side, so
# query/queryall/execute retry ONCE on a fresh connection — with idempotency
# discipline:
#   • a failure at PREPARE time (wrapped in StatementNotRun) provably ran
#     nothing — safe to retry any statement;
#   • stale-session errors (pooler dropped prepared statements / bind
#     mismatches) mean the statement never executed — also safe;
#   • a connection death DURING execute is ambiguous for writes, so only plain
#     SELECTs retry — writes fail loudly;
#   • inside a transaction the connection is pinned: never retry.

"""
    Postgres.StatementNotRun <: Exception

Wrapper indicating that a failure happened before a statement could possibly run on the
server (for example, during session setup or `PREPARE`).
"""
struct StatementNotRun <: Exception
    cause::Exception
end
Base.showerror(io::IO, e::StatementNotRun) = showerror(io, e.cause)

# Typed message extraction instead of `sprint(showerror, ::Any)` so error
# classifiers stay statically resolvable under `juliac --trim`.
function _error_message(@nospecialize(e))::String
    e isa ErrorException && begin
        m = e.msg
        return m isa String ? m : "ErrorException"
    end
    e isa Base.IOError && return e.msg
    e isa Reseau.TLS.TLSError && return e.message
    e isa API.Error && return e.message
    if e isa ArgumentError
        m = e.msg
        return m isa String ? m : ""
    end
    return ""
end

@noinline function _is_connection_error(@nospecialize(e))::Bool
    e isa EOFError && return true
    if e isa API.Error
        return startswith(e.code, "08") ||
               e.code == "57P01" || e.code == "57P02" || e.code == "57P03" ||
               _is_connection_error_message(e.message)
    end
    return _is_connection_error_message(_error_message(e))
end

_is_connection_error_message(message::String) =
    occursin("tls read failed", message) ||
    occursin("Connection reset by peer", message) ||
    occursin("Operation timed out", message) ||
    occursin("Broken pipe", message) ||
    occursin("broken pipe", message) ||
    occursin("read end of file", message) ||
    occursin("connection is closed", message)

# Server/session-state desyncs where our statement provably didn't execute. Only the
# driver's own errors count: an exception thrown by other code, such as a row type's
# constructor, can carry the same words after a write ran.
@noinline function _is_stale_session_error(@nospecialize(e))::Bool
    e isa API.Error || return false
    message = e.message
    # 0A000: a migration changed a cached statement's row shape.
    # 26000: the session no longer has the prepared statement.
    return (e.code == "0A000" && occursin("cached plan must not change result type", message)) ||
           e.code == "26000" ||
           occursin("unexpected message type: E", message) ||
           occursin("bind message supplies", message) ||
           occursin("prepared statement does not exist", message)
end

# Row decoding failed while consuming results — the statement already ran on
# the server, so this is NOT proof of a never-executed statement. Only reads retry.
@noinline function _is_result_decode_error(@nospecialize(e))::Bool
    e isa TypeError && e.expected === String && e.got === nothing && return true
    return occursin("in typeassert, expected String, got a value of type Nothing",
                    _error_message(e))
end

_is_select(sql::AbstractString) = startswith(uppercase(lstrip(sql)), "SELECT")

function _should_retry(@nospecialize(e), sql::AbstractString)
    isassigned(DB_CONNECTION) && return false
    if e isa StatementNotRun
        return _is_connection_error(e.cause) || _is_stale_session_error(e.cause)
    end
    _is_stale_session_error(e) && return true
    _is_result_decode_error(e) && return _is_select(sql)
    return _is_connection_error(e) && _is_select(sql)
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
        msg = "PG " * cause.code * ": " * cause.message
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
function pg_date_string(d::Date)::String
    return string(_lpad4(Dates.year(d)), '-', _lpad2(Dates.month(d)), '-', _lpad2(Dates.day(d)))
end

"""
    Postgres.pg_datetime_string(dt::DateTime) -> String
    Postgres.pg_datetime_string(t::Durations.Timestamp{Microsecond}) -> String

Format `dt` or `t` as an ISO-8601 timestamp literal at PostgreSQL's microsecond
resolution without routing through `Dates`' dynamic `show` machinery (safe under
`juliac --trim=safe`).
"""
function pg_datetime_string(dt::DateTime)::String
    ms = Dates.millisecond(dt)
    base = string(_lpad4(Dates.year(dt)), '-', _lpad2(Dates.month(dt)), '-', _lpad2(Dates.day(dt)),
                  'T', _lpad2(Dates.hour(dt)), ':', _lpad2(Dates.minute(dt)), ':', _lpad2(Dates.second(dt)))
    return ms == 0 ? base : string(base, '.', _lpad3(ms))
end

function pg_datetime_string(t::Durations.Timestamp{Microsecond})::String
    base = string(_lpad4(Dates.year(t)), '-', _lpad2(Dates.month(t)), '-', _lpad2(Dates.day(t)),
                  'T', _lpad2(Dates.hour(t)), ':', _lpad2(Dates.minute(t)), ':', _lpad2(Dates.second(t)))
    micros = mod(Dates.value(t), 1_000_000)
    micros == 0 && return base
    micros % 1000 == 0 && return string(base, '.', _lpad3(micros ÷ 1000))
    return string(base, '.', lpad(micros, 6, '0'))
end

const _pg_date_string = pg_date_string
const _pg_datetime_string = pg_datetime_string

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
        elseif v isa DateTime || v isa Durations.Timestamp{Microsecond}
            write(io, pg_datetime_string(v))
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
    p isa Durations.Timestamp{Microsecond} && return pg_datetime_string(p)
    p isa Vector{UInt8} && return _param(p)
    p isa Vector{String} && return _param(p)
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

@noinline function _normalize_params(@nospecialize(params))::Union{Nothing, Vector{Union{String, Missing}}}
    params === nothing && return nothing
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

# Use one read-only empty input for statements without parameters, so the
# checkout and driver only need one specialization per result type.
const _EMPTY_PARAMS = Union{String,Missing}[]

function _execute_once(::Type{T}, sql::String, params; forcenew::Bool = false) where {T}
    _count_query!()
    bindings = params === nothing ? _EMPTY_PARAMS : params
    with_db_connection(; forcenew) do
        return execute_prepared(_get_db_connection(), sql, bindings, T)
    end
end

function _query_once(::Type{T}, sql::String, params; forcenew::Bool = false) where {T}
    # Count decoded rows, since a row constructor can itself throw a "no rows" error.
    rows = _execute_once(Vector{T}, sql, params; forcenew)
    length(rows) > 1 && throw(ArgumentError(
        "query returned $(length(rows)) rows; use queryall for more than one"))
    return isempty(rows) ? nothing : rows[1]
end

"""
    Postgres.query(T, sql, params = nothing) -> Union{T, Nothing}

Run `sql` with `params` (a tuple or `Vector{Any}`) on the scoped pool and decode its row
as a `T`, or return `nothing` when there are no rows. More than one row throws an
`ArgumentError`; use [`queryall`](@ref Postgres.queryall) for multi-row queries.
`nothing` and `missing` parameters are bound as SQL `NULL`.
"""
function query(::Type{T}, sql::String, @nospecialize(params = nothing)) where {T}
    T === Any && throw(ArgumentError("query needs a row type; use execute when you don't need the rows"))
    params = _normalize_params(params)
    try
        return _query_once(T, sql, params)
    catch e
        _should_retry(e, sql) || rethrow()
        return _query_once(T, sql, params; forcenew = true)
    end
end

"""
    Postgres.queryall(T, sql, params = nothing) -> Vector{T}

Run `sql` with `params` on the scoped pool, like [`query`](@ref Postgres.query), and
decode every row as a `T`.
"""
function queryall(::Type{T}, sql::String, @nospecialize(params = nothing)) where {T}
    params = _normalize_params(params)
    try
        return _execute_once(Vector{T}, sql, params)
    catch e
        _should_retry(e, sql) || rethrow()
        return _execute_once(Vector{T}, sql, params; forcenew = true)
    end
end

@noinline function _prepare(conn::PgConnection, sql::String)
    return try
        # Assert the concrete statement type so execute stays statically typed under --trim.
        DBInterface.prepare(conn, sql)::PgStatement
    catch e
        # Nothing has executed yet — mark it so the retry policy knows
        # this failure is safe to retry for ANY statement.
        e isa Exception ? throw(StatementNotRun(e)) : rethrow()
    end
end

function execute_prepared(conn::PgConnection, sql::String, params, ::Type{T}) where {T}
    stmt = _prepare(conn, sql)
    return DBInterface.execute(stmt, params, T)
end

"""
    Postgres.execute(sql, params = nothing)

Run `sql` with `params` on the scoped pool, like [`query`](@ref Postgres.query), for
statements whose rows you do not need.
"""
function execute(sql::String, @nospecialize(params = nothing))
    params = _normalize_params(params)
    try
        return _execute_once(Any, sql, params)
    catch e
        _should_retry(e, sql) || rethrow()
        return _execute_once(Any, sql, params; forcenew = true)
    end
end
