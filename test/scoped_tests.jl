# Unit and live-database tests for Postgres scoped pools, typed queries,
# transactions, savepoints, snapshots, safe retries, and session timeouts.

struct _ScopedRejectsRow
    id::String
    _ScopedRejectsRow(id::String) = throw(ArgumentError("prepared statement does not exist"))
end

struct _ScopedEOFRow
    id::Int
    _ScopedEOFRow(id::Int) = throw(EOFError())
end

struct _ScopedNestedErrorRow
    id::Int
    _ScopedNestedErrorRow(id::Int) = throw(Postgres.StatementNotRun(EOFError()))
end

struct _ScopedEmptyInsideRow
    id::String
    _ScopedEmptyInsideRow(id::String) = (only(String[]); new(id))
end

_scoped_pg_error(code, message) = Postgres.API.Error("FATAL", code, message, (nothing for _ = 1:14)...)

function test_scoped_unit()
    backend_killed = _scoped_pg_error("57P01", "terminating connection due to administrator command")
    conn_failure = _scoped_pg_error("08006", "connection failure")
    unique_violation = _scoped_pg_error("23505", "duplicate key value violates unique constraint")
    stale_row_shape = _scoped_pg_error("0A000", "cached plan must not change result type")

    @testset "Scoped Postgres (unit)" begin
        @testset "query parameters" begin
            @test Postgres._normalize_params((Date(2026, 7, 19),)) == ["2026-07-19"]
            @test Postgres._normalize_params((DateTime(2026, 7, 19, 12, 34, 56),)) == ["2026-07-19T12:34:56"]
            @test Postgres._normalize_params((DateTime(2026, 7, 19, 12, 34, 56, 7),)) == ["2026-07-19T12:34:56.007"]
            micro(us) = Durations.Timestamp{Microsecond}(2026, 7, 19, 12, 34, 56) + Microsecond(us)
            @test Postgres._normalize_params((micro(0), micro(7_000), micro(7_008))) ==
                ["2026-07-19T12:34:56Z", "2026-07-19T12:34:56.007Z", "2026-07-19T12:34:56.007008Z"]
            @test Postgres._normalize_params(([1, 2, 3],)) == ["{1, 2, 3}"]
            @test Postgres._normalize_params((Bool[true, false],)) == ["{true,false}"]
            @test Postgres._normalize_params((Union{Bool,Nothing}[true, nothing, false],)) == ["{true,NULL,false}"]
            @test Postgres._normalize_params((Union{String,Nothing}["a", "b\"c\\d", nothing, "NULL"],)) ==
                ["{\"a\",\"b\\\"c\\\\d\",NULL,\"NULL\"}"]
            @test Postgres._normalize_params((Union{String,Missing}["x", missing],)) == ["{\"x\",NULL}"]
            @test Postgres._normalize_params((Union{Int,Nothing}[1, nothing, -2],)) == ["{1,NULL,-2}"]
            @test Postgres._normalize_params((Int32[1, 2],)) == ["{1, 2}"]
            @test Postgres._normalize_params((Union{Int32,Nothing}[Int32(4), nothing],)) == ["{4,NULL}"]
            @test Postgres._normalize_params((Union{Float64,Nothing}[1.5, nothing],)) == ["{1.5,NULL}"]
            @test Postgres._normalize_params(([Date(2026, 7, 19), Date(2026, 8, 1)],)) == ["{2026-07-19,2026-08-01}"]
            @test Postgres._normalize_params((Union{Date,Nothing}[Date(2026, 7, 19), nothing],)) == ["{2026-07-19,NULL}"]
            @test Postgres._normalize_params(([DateTime(2026, 7, 19, 12, 34, 56)],)) == ["{2026-07-19T12:34:56}"]
            @test Postgres._normalize_params((Union{DateTime,Nothing}[nothing, DateTime(2026, 7, 19, 12, 34, 56, 7)],)) ==
                ["{NULL,2026-07-19T12:34:56.007}"]
            @test Postgres._normalize_params(([micro(0), micro(7_008)],)) ==
                ["{2026-07-19T12:34:56Z,2026-07-19T12:34:56.007008Z}"]
            @test Postgres._normalize_params((Union{Durations.Timestamp{Microsecond},Nothing}[micro(7_000), nothing],)) ==
                ["{2026-07-19T12:34:56.007Z,NULL}"]
            @test Postgres._normalize_params((Union{Float64,Missing}[], Union{Int32,Missing}[missing, 7],
                Union{Bool,Missing}[false, missing], Union{Durations.Timestamp{Microsecond},Missing}[missing, micro(1)])) ==
                ["{}", "{NULL,7}", "{false,NULL}", "{NULL,2026-07-19T12:34:56.000001Z}"]
            @test Postgres.pg_date_string(Date(2026, 7, 19)) == "2026-07-19"
            @test Postgres.pg_datetime_string(micro(7_008)) == "2026-07-19T12:34:56.007008"
            @test isequal(Postgres._normalize_params((nothing, missing, true)), [missing, missing, "true"])
            @test Postgres._normalize_params(ntuple(identity, 26)) == string.(1:26)
            @test Postgres._normalize_params(Any["a", 1]) == ["a", "1"]
            @test Postgres._normalize_params(()) == Union{String,Missing}[]
            @test Postgres._normalize_params(nothing) == Union{String,Missing}[]
            @test Base.return_types(Postgres._normalize_params, (Any,)) == [Vector{Union{String,Missing}}]
            @test_throws ArgumentError Postgres._normalize_params((:symbol,))
            @test Postgres._normalize_params(ntuple(identity, 40)) == string.(1:40)
        end

        @testset "pool settings" begin
            scoped_pool = Ref{Postgres.DBPool}()
            Postgres.with_db_pool("localhost", "user", "password", "database", 5432;
                    limit = 3, idle_evict_seconds = 0, application_name = "test-app",
                    statement_timeout_ms = 30_000, lock_timeout_ms = 5_000,
                    idle_in_transaction_session_timeout_ms = 60_000) do
                scoped_pool[] = Postgres.current_pool()
                @test Postgres.current_pool() === Postgres._get_db_pool()
                @test Postgres.pool_limit() == 3
                @test Postgres.pool_stats() == (limit = 3, in_use = 0, in_pool = 0)
                @test scoped_pool[].idle_evict_seconds == 0
                @test scoped_pool[].application_name == "test-app"
                @test scoped_pool[].timeout_settings !== nothing
                @test scoped_pool[].schema_generation == 0
                @test Postgres.invalidate_schema!("other-database") == (pools = 0, closed_idle = 0, retiring_active = 0)
                @test Postgres.invalidate_schema!("database") == (pools = 1, closed_idle = 0, retiring_active = 0)
                @test scoped_pool[].schema_generation == 1
            end
            @test scoped_pool[].draining[]

            failed_pool = Ref{Postgres.DBPool}()
            @test_throws ErrorException Postgres.with_db_pool("localhost", "user", "password", "database"; persist = true) do
                failed_pool[] = Postgres.current_pool()
                error("startup failed")
            end
            @test failed_pool[].draining[]

            Postgres.with_db_pool("localhost", "user", "password", "database") do
                pool = Postgres.current_pool()
                @test (pool.port, pool.limit, pool.idle_evict_seconds, pool.application_name) ==
                    (5432, 100, 300.0, "Postgres")
                @test (pool.statement_cache_maxsize, pool.prefer_ipv4, pool.time_zone, pool.timestamps_as_text) ==
                    (1024, false, "UTC", false)
                @test pool.timeout_settings === nothing
            end
            for bad in ((; limit = 0), (; idle_evict_seconds = -1), (; statement_cache_maxsize = 0),
                        (; time_zone = "UTC'; DROP TABLE users; --"),
                        (; statement_timeout_ms = -1), (; lock_timeout_ms = -1),
                        (; connect_timeout_seconds = -1), (; read_timeout_seconds = -1),
                        (; statement_timeout_ms = Int(typemax(Int32)) + 1),
                        (; idle_in_transaction_session_timeout_ms = -1))
                @test_throws ArgumentError Postgres.with_db_pool(() -> nothing, "localhost", "user", "password", "database"; bad...)
            end
            @test_throws ErrorException Postgres.query(Int, "SELECT 1")
            @test_throws ErrorException Postgres.current_pool()
            @test_throws ErrorException Postgres.current_connection()
        end

        @testset "retry policy" begin
            @test Postgres._is_connection_error(EOFError())
            @test Postgres._is_connection_error(SystemError("read", Base.Libc.ECONNRESET))
            @test Postgres._is_connection_error(SystemError("write", Base.Libc.EPIPE))
            @test !Postgres._is_connection_error(SystemError("open", Base.Libc.ENOENT))
            @test !Postgres._is_connection_error(InterruptException())
            @test !Postgres._is_connection_error(ErrorException("Broken pipe"))
            @test Postgres._is_connection_error(backend_killed)
            @test Postgres._is_connection_error(conn_failure)
            @test !Postgres._is_connection_error(unique_violation)
            @test Postgres._rejected_binding(stale_row_shape)
            @test Postgres._rejected_binding(_scoped_pg_error("26000", "missing"))
            @test !Postgres._rejected_binding(_scoped_pg_error("0A000", "feature not supported"))
            @test !Postgres._rejected_binding(_scoped_pg_error("P0001", "prepared statement does not exist"))
        end

        @testset "errors" begin
            @test Postgres.error_brief(ErrorException("é"^1000)) == "é"^1000
            @test Postgres.error_brief(ErrorException("x"^2000)) == "x"^1500
            @test Postgres.error_brief(unique_violation) == "PG 23505: duplicate key value violates unique constraint"
            detailed_violation = Postgres.API.Error("ERROR", "23505",
                "duplicate key value violates unique constraint",
                "Key (email)=(secret@example.com) already exists.", (nothing for _ = 1:13)...)
            @test Postgres.error_brief(detailed_violation) == "PG 23505: duplicate key value violates unique constraint"
            @test Postgres.error_brief(Postgres.StatementNotRun(detailed_violation)) == Postgres.error_brief(detailed_violation)
            @test Postgres.error_brief(Postgres.StatementNotRun(detailed_violation); include_detail = true) ==
                Postgres.error_brief(detailed_violation; include_detail = true)
            @test Postgres.error_brief(detailed_violation; include_detail = true) ==
                "PG 23505: duplicate key value violates unique constraint (Key (email)=(secret@example.com) already exists.)"
            @test_throws ArgumentError Postgres.savepoint(() -> 1)
            @test Postgres.error_brief(KeyError(:x)) == "KeyError: key not found"
            @test sprint(showerror, Postgres.StatementNotRun(EOFError())) == sprint(showerror, EOFError())
            timeout = Postgres.Error("connection timed out")
            @test Postgres.sqlstate(timeout) === nothing
            @test Postgres.error_brief(timeout) == "PG: connection timed out"
            @test Postgres.sqlstate(unique_violation) == "23505"
            @test Postgres.sqlstate(ErrorException("x")) === nothing
            @test Postgres.sqlstate(Postgres.StatementNotRun(_scoped_pg_error("42P01", "relation \"nope\" does not exist"))) == "42P01"
        end

        @testset "drain wakes a busy checkout" begin
            started = Channel{TCPSocket}(1)
            with_fake_server(serve_idle(sock -> begin
                read_unnamed_segment(sock)
                put!(started, sock)
                drain(sock)
            end)) do port, accepted
                Postgres.with_db_pool("127.0.0.1", "u", "p", "db", port; time_zone = nothing) do
                    pool = Postgres.current_pool()
                    query = @async connect_err(() -> Postgres.execute("SELECT 1"))
                    @test timedwait(() -> isready(started) || istaskdone(query), 10) == :ok
                    @test isready(started)
                    isready(started) || return
                    sock = take!(started)
                    shutdown = @async Postgres.drain!(pool)
                    try
                        @test timedwait(() -> istaskdone(shutdown) && istaskdone(query), 5) == :ok
                    finally
                        close(sock)
                    end
                    @test fetch(shutdown) == 1
                    @test fetch(query) isa Exception
                    @test Postgres.pool_stats().in_use == 0
                    @test accepted[] == 1
                end
            end
        end

        @testset "spawned reads" begin
            Postgres.with_db_pool("localhost", "user", "password", "database"; limit = 4) do
                @test fetch(Postgres.spawn_read(() -> 6 * 7, Int)) == 42
                @test_throws ArgumentError("bad id") fetch(Postgres.spawn_read(() -> throw(ArgumentError("bad id")), Int))
                release = Channel{Nothing}(2)
                held = [Postgres.spawn_read(() -> (take!(release); 1), Int) for _ in 1:2]
                third = Postgres.spawn_read(() -> 3, Int)
                @test third.task === nothing
                @test !any(read -> istaskdone(read.task), held)
                failed = Postgres.spawn_read(() -> throw(ArgumentError("bad id")), Int)
                @test failed.task === nothing
                @test_throws ArgumentError("bad id") fetch(failed)
                Postgres.with_db_pool("localhost", "user", "password", "other"; limit = 2) do
                    other = Postgres.spawn_read(() -> 9, Int)
                    @test other.task !== nothing
                    @test fetch(other) == 9
                end
                foreach(_ -> put!(release, nothing), 1:2)
                @test sum(fetch, held) + fetch(third) == 5
            end
            for _ in 1:2
                @test_throws ErrorException Postgres.spawn_read(() -> 1, Int)
            end
            Postgres.with_db_pool("localhost", "user", "password", "database"; limit = 4) do
                read = Postgres.spawn_read(() -> (sleep(0.05); 1), Int)
                @test !istaskdone(read.task)
                @test fetch(read) == 1
                started = Channel{Nothing}(1)
                cancelled = Postgres.spawn_read(Int) do
                    put!(started, nothing)
                    wait()
                end
                take!(started)
                schedule(cancelled.task, InterruptException(); error = true)
                @test_throws InterruptException fetch(cancelled)
                @test isempty(Postgres.current_pool().readers)
            end
        end
    end
end

function test_scoped_database(cfg)
    with_test_pool(f; kwargs...) =
        Postgres.with_db_pool(f, cfg.host, cfg.user, cfg.password, cfg.dbname, cfg.port; kwargs...)

    @testset "Scoped Postgres (database)" begin
        with_test_pool(; limit = 4) do
            Postgres.execute("DROP TABLE IF EXISTS postgres_scoped_items")
            created = Postgres.execute("""
                CREATE TABLE postgres_scoped_items (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, size INT, added_at TIMESTAMPTZ NOT NULL DEFAULT now())""")
            Item = @NamedTuple{id::String, name::String, size::Union{Int,Nothing}}

            try
                @testset "scoped command tags" begin
                    @test Postgres.command_tag(created) == "CREATE TABLE"
                    @test Postgres.rows_affected(created) === nothing
                    empty_update = Postgres.execute("UPDATE postgres_scoped_items SET size = 1 WHERE false")
                    @test Postgres.command_tag(empty_update) == "UPDATE 0"
                    @test Postgres.rows_affected(empty_update) === 0
                end

                @testset "typed queries" begin
                    Postgres.execute("INSERT INTO postgres_scoped_items (id, name, size) VALUES (\$1, \$2, \$3)", ("a", "Alpha", 3))
                    Postgres.execute("INSERT INTO postgres_scoped_items (id, name, size) VALUES (\$1, \$2, \$3)", ("b", "Bravo", nothing))
                    @test Postgres.query(Item, "SELECT id, name, size FROM postgres_scoped_items WHERE id = \$1", ("a",)) ==
                        (id = "a", name = "Alpha", size = 3)
                    @test Postgres.query(Item, "SELECT id, name, size FROM postgres_scoped_items WHERE id = \$1", ("z",)) === nothing
                    @test Postgres.queryall(Item, "SELECT id, name, size FROM postgres_scoped_items ORDER BY id") ==
                        [(id = "a", name = "Alpha", size = 3), (id = "b", name = "Bravo", size = nothing)]
                    @test Postgres.query(@NamedTuple{n::Int}, "SELECT \$1::int + 1 AS n", (41,)).n == 42
                    @test length(fetch(Postgres.spawn_queryall(Item, "SELECT id, name, size FROM postgres_scoped_items ORDER BY id"))) == 2
                end

                @testset "reuse a scoped statement after a conversion error" begin
                    sql = raw"SELECT i AS x, 'row' AS s FROM generate_series(1, $1::int) i"
                    Postgres.with_db_connection() do
                        @test_throws InexactError Postgres.queryall(Int8Row, sql, (200,))
                        @test Postgres.query(@NamedTuple{x::Int, s::String}, sql, (1,)) == (x=1, s="row")
                        @test only(Postgres.execute(sql, (1,))).x == 1
                    end
                end

                @testset "omitted and empty statement parameters" begin
                    Row = @NamedTuple{n::Int}
                    Postgres.with_db_connection() do
                        @test Postgres.query(Row, "SELECT 1 AS n").n == 1
                        @test Postgres.queryall(Row, "SELECT 1 AS n", ()) == [(n = 1,)]
                        @test Postgres.query(Row, raw"SELECT $1::int AS n", (2,)).n == 2
                        @test_throws Postgres.PostgresInterfaceError Postgres.query(Row, raw"SELECT $1::int AS n")
                        @test Postgres.query(Row, "SELECT 1 AS n", nothing).n == 1
                        @test Postgres.query(Row, raw"SELECT $1::int AS n", (3,)).n == 3
                    end
                end

                @testset "transactions" begin
                    @test_throws ErrorException Postgres.transaction() do
                        Postgres.execute("INSERT INTO postgres_scoped_items (id, name) VALUES ('c', 'Charlie')")
                        @test Postgres.in_transaction()
                        error("roll it back")
                    end
                    @test Postgres.query(Item, "SELECT id, name, size FROM postgres_scoped_items WHERE id = 'c'") === nothing
                    count = Postgres.transaction() do
                        Postgres.execute("INSERT INTO postgres_scoped_items (id, name) VALUES ('c', 'Charlie')")
                        inner = Postgres.transaction() do
                            Postgres.query(@NamedTuple{pid::Int}, "SELECT pg_backend_pid() AS pid").pid
                        end
                        @test inner == Postgres.query(@NamedTuple{pid::Int}, "SELECT pg_backend_pid() AS pid").pid
                        Postgres.query(@NamedTuple{n::Int}, "SELECT count(*)::int AS n FROM postgres_scoped_items").n
                    end
                    @test count == 3
                    @test !Postgres.in_transaction()
                    @test_throws Postgres.PostgresInterfaceError Postgres.transaction() do
                        Postgres.execute("ROLLBACK")
                    end
                    for fail in (false, true)
                        Postgres.with_db_connection() do
                            conn = Postgres.current_connection()
                            err = connect_err() do
                                Postgres.transaction() do
                                    Postgres.start_transaction(conn)
                                    Postgres.start_transaction(conn)
                                    fail && error("body failed")
                                end
                            end
                            @test fail ? err == ErrorException("body failed") : err isa Postgres.PostgresInterfaceError
                            @test !Postgres.in_transaction(conn)
                            @test !conn.server_in_transaction
                            @test isopen(conn)
                        end
                    end
                    @test Postgres.pool_stats().in_use == 0
                    err = try
                        Postgres.execute("INSERT INTO postgres_scoped_items (id, name) VALUES ('a', 'Again')")
                    catch e
                        e
                    end
                    @test Postgres.sqlstate(err) == "23505"
                    @test Postgres.constraint_name(err) == "postgres_scoped_items_pkey"
                    N = Union{Nothing,@NamedTuple{n::Int}}
                    err = try
                        Postgres.transaction() do
                            read = Postgres.spawn_read(() -> Postgres.query(@NamedTuple{n::Int}, "SELECT 'x'::int AS n"), N)
                            Postgres.query(@NamedTuple{n::Int}, "SELECT 1 AS n")
                            fetch(read)
                        end
                    catch e
                        e
                    end
                    @test Postgres.sqlstate(err) == "22P02"
                    # A parameter mismatch on a cache miss aborts the transaction
                    # even though the driver translates it to an interface error.
                    @test_throws Postgres.PostgresInterfaceError Postgres.transaction() do
                        Postgres.spawn_read(() -> Postgres.query(@NamedTuple{n::Int}, raw"SELECT $1::int + 99 AS n"), N)
                        Postgres.execute("SELECT 1")
                    end
                    Postgres.transaction() do
                        read = Postgres.spawn_read(() -> throw(ArgumentError("bad id")), Int)
                        @test Postgres.query(@NamedTuple{n::Int}, "SELECT 1 AS n").n == 1
                        @test_throws ArgumentError("bad id") fetch(read)
                    end
                end

                @testset "one row or none" begin
                    @test_throws ArgumentError Postgres.query(@NamedTuple{n::Int}, "SELECT n FROM generate_series(1, 2) n")
                    @test_throws ArgumentError Postgres.query(Any, "SELECT n FROM generate_series(1, 2) n")
                    @test_throws ArgumentError Postgres.queryall(Any, "SELECT 1")
                    err = try
                        Postgres.query(@NamedTuple{n::Int}, "SELECT n FROM postgres_scoped_missing")
                    catch e
                        e
                    end
                    @test Postgres.sqlstate(err) == "42P01"
                    @test_throws ArgumentError Postgres.query(_ScopedEmptyInsideRow,
                        "INSERT INTO postgres_scoped_items (id, name) VALUES ('s', 'Sierra') RETURNING id")
                end

                @testset "a write whose row fails to decode runs once" begin
                    @test_throws ArgumentError Postgres.query(_ScopedRejectsRow,
                        "INSERT INTO postgres_scoped_items (id, name) VALUES (md5(random()::text), 'Romeo') RETURNING id")
                    @test Postgres.query(@NamedTuple{n::Int},
                        "SELECT count(*)::int AS n FROM postgres_scoped_items WHERE name = 'Romeo'").n == 1
                end

                @testset "side effects survive a lost result exactly once" begin
                    Postgres.execute("CREATE SEQUENCE postgres_scoped_calls")
                    try
                        last_call() = Postgres.query(@NamedTuple{n::Int},
                            "SELECT last_value AS n FROM postgres_scoped_calls").n
                        sql = "SELECT nextval('postgres_scoped_calls') AS id"
                        @test_throws EOFError Postgres.query(_ScopedEOFRow, sql)
                        @test last_call() == 1
                        @test_throws Postgres.StatementNotRun Postgres.queryall(_ScopedNestedErrorRow, sql)
                        @test last_call() == 2
                        # An error from Execute can have the SQLSTATE of a missing binding.
                        err = try
                            Postgres.execute(raw"""
                                DO $$ BEGIN
                                    PERFORM nextval('postgres_scoped_calls');
                                    RAISE EXCEPTION 'missing' USING ERRCODE = '26000';
                                END $$""")
                        catch e
                            e
                        end
                        @test err isa Postgres.Error
                        @test Postgres.sqlstate(err) == "26000"
                        @test last_call() == 3
                        @test_throws EOFError Postgres.transaction() do
                            Postgres.execute(sql)
                            throw(EOFError())
                        end
                        @test last_call() == 4
                        # Disconnect while running a SELECT with an observable effect.
                        Postgres.with_query_counter() do
                            failure = try
                                Postgres.execute("""
                                    SELECT pg_terminate_backend(pg_backend_pid())
                                    WHERE nextval('postgres_scoped_calls') > 0""")
                            catch e
                                e
                            end
                            @test Postgres.sqlstate(failure) == "57P01"
                            @test Postgres.query_count() == 1
                        end
                        @test last_call() == 5
                    finally
                        Postgres.execute("DROP SEQUENCE postgres_scoped_calls")
                    end
                end

                @testset "stray transaction eviction" begin
                    stray_pid = Postgres.with_db_connection() do
                        DBInterface.execute(Postgres.current_connection(), "BEGIN")
                        Postgres.query(@NamedTuple{pid::Int}, "SELECT pg_backend_pid() AS pid").pid
                    end
                    stray_session(pid) = with_test_pool() do
                        Postgres.query(@NamedTuple{n::Int},
                            "SELECT count(*)::int AS n FROM pg_stat_activity WHERE pid = \$1", (pid,)).n
                    end
                    for _ in 1:50
                        stray_session(stray_pid) == 0 && break
                        sleep(0.1)
                    end
                    @test stray_session(stray_pid) == 0
                    Postgres.transaction() do
                        @test Postgres.query(@NamedTuple{pid::Int}, "SELECT pg_backend_pid() AS pid").pid != stray_pid
                        Postgres.execute("INSERT INTO postgres_scoped_items (id, name) VALUES ('t', 'Tango')")
                    end
                    seen = Postgres.with_db_connection(; forcenew = true) do
                        Postgres.query(Item, "SELECT id, name, size FROM postgres_scoped_items WHERE id = 't'")
                    end
                    @test seen == (id = "t", name = "Tango", size = nothing)
                end

                @testset "deallocated statement retry" begin
                    Postgres.with_db_connection() do
                        @test Postgres.query(@NamedTuple{n::Int}, "SELECT 7 AS n").n == 7
                        Postgres.execute("DEALLOCATE ALL")
                    end
                    Postgres.with_query_counter() do
                        @test Postgres.query(@NamedTuple{n::Int}, "SELECT 7 AS n").n == 7
                        @test Postgres.query_count() == 2
                    end
                    Postgres.with_db_connection() do
                        Postgres.execute("DEALLOCATE ALL")
                        Postgres.with_query_counter() do
                            @test_throws Postgres.StatementNotRun Postgres.query(@NamedTuple{n::Int}, "SELECT 7 AS n")
                            @test Postgres.query_count() == 1
                        end
                    end
                end

                @testset "snapshots and one session" begin
                    @test Postgres.read_snapshot() do
                        Postgres.query(@NamedTuple{level::String}, "SELECT current_setting('transaction_isolation') AS level").level
                    end == "repeatable read"
                    pids = Postgres.with_db_connection() do
                        [Postgres.query(@NamedTuple{pid::Int}, "SELECT pg_backend_pid() AS pid").pid for _ in 1:3]
                    end
                    @test allequal(pids)
                end

                @testset "savepoints and typed array parameters" begin
                    @test_throws ArgumentError Postgres.savepoint(() -> nothing)
                    Postgres.transaction() do
                        @test_throws ArgumentError Postgres.savepoint(() -> nothing, "bad; DROP TABLE x")
                        @test_throws ArgumentError Postgres.savepoint(() -> nothing, "1starts_with_digit")
                        Postgres.execute("INSERT INTO postgres_scoped_items (id, name, size) VALUES ('sp_outer', 'Outer', 1)")
                        failed_err = try
                            Postgres.savepoint() do
                                Postgres.execute("INSERT INTO postgres_scoped_items (id, name, size) VALUES ('sp_inner', 'Inner', 2)")
                                Postgres.execute("INSERT INTO postgres_scoped_items (id, name, size) VALUES ('sp_outer', 'Duplicate', 3)")
                            end
                            nothing
                        catch e
                            e
                        end
                        @test Postgres.sqlstate(failed_err) == "23505"
                        for name in ("", "bad\n", "two words", repeat("x", 64))
                            @test_throws ArgumentError Postgres.savepoint(() -> nothing, name)
                        end
                        @test Postgres.savepoint(() -> 7, "select") == 7
                        @test Postgres.savepoint(() -> 8, repeat("z", 63)) == 8

                        swallowed = try
                            Postgres.savepoint() do
                                try
                                    Postgres.execute("INSERT INTO postgres_scoped_items (id, name, size) VALUES ('sp_outer', 'Dup', 3)")
                                catch e
                                    Postgres.sqlstate(e) == "23505" || rethrow()
                                end
                            end
                        catch e
                            e
                        end
                        @test Postgres.sqlstate(swallowed) == "25P02"
                        @test_throws ErrorException Postgres.savepoint() do
                            Postgres.savepoint() do
                                Postgres.execute("INSERT INTO postgres_scoped_items (id, name, size) VALUES ('sp_child', 'Nested', 4)")
                            end
                            error("undo both")
                        end
                        @test Postgres.query(Item, "SELECT id, name, size FROM postgres_scoped_items WHERE id = 'sp_child'") === nothing
                        val = Postgres.savepoint() do
                            Postgres.savepoint("custom_sp_1") do
                                Postgres.execute("INSERT INTO postgres_scoped_items (id, name, size) VALUES ('sp_nested', 'Nested', 4)")
                                return 42
                            end
                        end
                        @test val == 42
                    end
                    @test Postgres.query(Item, "SELECT id, name, size FROM postgres_scoped_items WHERE id = 'sp_outer'").name == "Outer"
                    @test Postgres.query(Item, "SELECT id, name, size FROM postgres_scoped_items WHERE id = 'sp_inner'") === nothing
                    @test Postgres.query(Item, "SELECT id, name, size FROM postgres_scoped_items WHERE id = 'sp_nested'").size == 4

                    disconnected = connect_err() do
                        Postgres.transaction() do
                            Postgres.savepoint() do
                                Postgres.execute("SELECT pg_terminate_backend(pg_backend_pid())")
                            end
                        end
                    end
                    @test Postgres.sqlstate(disconnected) == "57P01"

                    rows = Postgres.queryall(@NamedTuple{t::Union{String,Nothing}, b::Bool, n::Union{Int,Nothing}, d::Date},
                        """
                        SELECT t, b, n, d
                        FROM unnest(\$1::text[], \$2::bool[], \$3::int[], \$4::date[]) AS v(t, b, n, d)
                        """,
                        (
                            Union{String,Nothing}["hi\"there\\yo", nothing, "NULL"],
                            Bool[true, false, true],
                            Union{Int,Nothing}[10, nothing, 30],
                            Date[Date(2026, 7, 19), Date(2026, 7, 20), Date(2026, 7, 21)],
                        ))
                    @test rows == [
                        (t = "hi\"there\\yo", b = true, n = 10, d = Date(2026, 7, 19)),
                        (t = nothing, b = false, n = nothing, d = Date(2026, 7, 20)),
                        (t = "NULL", b = true, n = 30, d = Date(2026, 7, 21)),
                    ]
                    @test Postgres.query(@NamedTuple{ok::Bool},
                        "SELECT \$1::timestamp[] IS NOT DISTINCT FROM ARRAY[NULL, timestamp '2026-07-19 00:00:00.000001'] AS ok",
                        (Union{Durations.Timestamp{Microsecond},Missing}[missing, Durations.Timestamp{Microsecond}(2026, 7, 19, 0, 0, 0) + Microsecond(1)],)).ok
                end

                @testset "counting statements and connection settings" begin
                    n = Postgres.with_query_counter() do
                        Postgres.query(@NamedTuple{n::Int}, "SELECT 1 AS n")
                        Postgres.queryall(@NamedTuple{n::Int}, "SELECT 1 AS n")
                        Postgres.execute("SELECT 1")
                        Postgres.query_count()
                    end
                    @test n == 3
                    @test Postgres.query_count() == 0
                    @test Postgres.query(@NamedTuple{zone::String}, "SELECT current_setting('TimeZone') AS zone").zone == "UTC"
                    @test Postgres.query(@NamedTuple{at::DateTime}, "SELECT added_at AS at FROM postgres_scoped_items WHERE id = 'a'").at isa DateTime
                    @test only(Postgres.execute("SELECT TIMESTAMPTZ '2026-01-02 03:04:05Z' AS at")).at isa Durations.Timestamp{Microsecond}
                    @test Postgres.pool_stats().in_pool >= 1
                end
            finally
                Postgres.execute("DROP TABLE IF EXISTS postgres_scoped_items")
            end
        end

        with_test_pool(; time_zone = "America/Denver", timestamps_as_text = true,
                       application_name = "postgres-scoped-test",
                       statement_timeout_ms = 12_345, lock_timeout_ms = 2_345,
                       idle_in_transaction_session_timeout_ms = 34_567) do
            @test Postgres.query(@NamedTuple{zone::String}, "SELECT current_setting('TimeZone') AS zone").zone == "America/Denver"
            @test Postgres.query(@NamedTuple{at::String}, "SELECT TIMESTAMPTZ '2026-01-02 03:04:05Z' AS at").at ==
                "2026-01-01 20:04:05-07"
            instant = Durations.Timestamp{Microsecond}(2026, 1, 2, 3, 4, 5) + Microsecond(123)
            @test Postgres.query(@NamedTuple{ok::Bool}, raw"""
                SELECT $1::timestamptz = timestamptz '2026-01-02 03:04:05.000123Z'
                       AND ($2::timestamptz[])[1] = $1::timestamptz AS ok""", (instant, [instant])).ok
            @test Postgres.query(@NamedTuple{name::String}, "SELECT current_setting('application_name') AS name").name ==
                "postgres-scoped-test"
            @test Postgres.query(@NamedTuple{s::String, l::String, i::String}, """
                SELECT current_setting('statement_timeout') AS s,
                       current_setting('lock_timeout') AS l,
                       current_setting('idle_in_transaction_session_timeout') AS i
                """) == (s = "12345ms", l = "2345ms", i = "34567ms")
        end

        @testset "pool lifetime and waiting tasks" begin
            with_test_pool(; limit = 1, prefer_ipv4 = true, connect_timeout_seconds = 10,
                           read_timeout_seconds = 30) do
                pool = Postgres.current_pool()
                conn = Postgres.with_db_connection(Postgres.current_connection)
                @test conn.connect_timeout == 10
                @test conn.socket.read_timeout_ns == 30_000_000_000
                @test Postgres.with_db_connection(Postgres.current_connection) === conn
                replacement = Postgres.with_db_connection(Postgres.current_connection; forcenew = true)
                @test !isopen(conn)
                @test isopen(replacement)
                Postgres.with_db_connection() do
                    close(Postgres.current_connection())
                end
                @test Postgres.pool_stats() == (limit = 1, in_use = 0, in_pool = 0)

                # The same physical connection can be on loan again by the time
                # a child wakes up. Inheriting scope cannot extend a checkout.
                resume = Channel{Nothing}(1)
                child = Postgres.transaction() do
                    owner = current_task()
                    @test fetch(Postgres.spawn_read(current_task, Task)) === owner
                    @async begin
                        take!(resume)
                        try
                            Postgres.execute("SELECT 1")
                        catch e
                            e
                        end
                    end
                end
                Postgres.with_db_connection() do
                    put!(resume, nothing)
                    @test fetch(child) isa ArgumentError
                    @test Postgres.pool_stats().in_use == 1
                    @test Postgres.invalidate_schema!(cfg.dbname).retiring_active == 1
                end
                @test Postgres.pool_stats().in_pool == 0

                # A cancelled waiter must not strand another waiter or take a slot.
                held = Postgres._acquire_connection(pool)
                waiter() = try
                    Postgres.with_db_connection(Postgres.current_connection)
                catch err
                    err
                end
                first_waiter = @async waiter()
                second_waiter = @async waiter()
                yield()
                @test !istaskdone(first_waiter) && !istaskdone(second_waiter)
                schedule(first_waiter, InterruptException(); error = true)
                @test fetch(first_waiter) isa InterruptException
                Postgres._finish_checkout!(pool, held)
                @test timedwait(() -> istaskdone(second_waiter), 5) == :ok
                istaskdone(second_waiter) && @test fetch(second_waiter) === held
                @test Postgres.pool_stats() == (limit = 1, in_use = 0, in_pool = 1)

                held = Postgres._acquire_connection(pool)
                waiting = [@async waiter() for _ in 1:3]
                yield()
                @test !any(istaskdone, waiting)
                @test Postgres.drain!(pool) == 1
                Postgres._finish_checkout!(pool, held)
                @test !isopen(held)
                @test timedwait(() -> all(istaskdone, waiting), 5) == :ok
                @test all(t -> istaskdone(t) && fetch(t) isa ErrorException, waiting)
                @test Postgres.pool_stats() == (limit = 1, in_use = 0, in_pool = 0)
                @test Postgres.drain!(pool) == 0
                @test_throws ErrorException Postgres.with_db_connection(() -> nothing)
            end

            with_test_pool(; limit = 2) do
                ready = Channel{Nothing}(2)
                release = Channel{Nothing}(2)
                hold() = Postgres.with_db_connection() do
                    put!(ready, nothing)
                    take!(release)
                    Postgres.current_connection()
                end
                held = [Threads.@spawn hold() for _ in 1:2]
                take!(ready)
                take!(ready)
                @test Postgres.pool_stats() == (limit = 2, in_use = 2, in_pool = 0)
                waiting = @async Postgres.with_db_connection(Postgres.current_connection)
                yield()
                @test !istaskdone(waiting)
                put!(release, nothing)
                put!(release, nothing)
                sessions = fetch.(held)
                @test sessions[1] !== sessions[2]
                @test fetch(waiting) in sessions
                @test Postgres.pool_stats() == (limit = 2, in_use = 0, in_pool = 2)
                @test Postgres.invalidate_schema!(cfg.dbname).closed_idle == 2
                @test all(!isopen, sessions)
            end

            with_test_pool(; limit = 1, idle_evict_seconds = 0.001) do
                previous = Postgres.with_db_connection(Postgres.current_connection)
                sleep(0.01)
                @test Postgres.with_db_connection(Postgres.current_connection) !== previous
                @test !isopen(previous)
            end

            with_test_pool(; limit = 1, time_zone = "Invalid/Zone") do
                for _ in 1:2
                    @test_throws Postgres.StatementNotRun Postgres.with_db_connection(() -> error("ran"))
                    @test Postgres.pool_stats() == (limit = 1, in_use = 0, in_pool = 0)
                end
            end
        end

        @testset "timeouts before BEGIN and after ROLLBACK" begin
            with_test_pool(; limit = 1, lock_timeout_ms = 1234, idle_in_transaction_session_timeout_ms = 0) do
                settings() = Postgres.query(@NamedTuple{l::String, i::String}, """
                    SELECT current_setting('lock_timeout') AS l,
                           current_setting('idle_in_transaction_session_timeout') AS i""")
                expected = (l = "1234ms", i = "0")
                @test_throws ErrorException Postgres.transaction() do
                    @test settings() == expected
                    Postgres.execute("SET LOCAL lock_timeout = 2345")
                    @test settings().l == "2345ms"
                    error("rollback")
                end
                @test settings() == expected
                @test Postgres.with_db_connection(settings; forcenew = true) == expected
                @test Postgres.read_snapshot() do
                    @test settings() == expected
                    Postgres.query(@NamedTuple{r::String}, "SELECT current_setting('transaction_read_only') AS r").r
                end == "on"
            end
        end

        @testset "pool scoping, held-connection errors, and schema invalidation" begin
            with_test_pool() do
                Postgres.with_db_connection() do
                    @test_throws ArgumentError with_test_pool(() -> Postgres.query(@NamedTuple{n::Int}, "SELECT 1 AS n"))
                end
                Postgres.transaction() do
                    @test_throws ArgumentError with_test_pool(() -> nothing)
                end
                @test with_test_pool(() -> Postgres.pool_stats().in_use) == 0
            end

            with_test_pool() do
                err = Postgres.with_db_connection() do
                    pid = Postgres.query(@NamedTuple{pid::Int}, "SELECT pg_backend_pid() AS pid").pid
                    DBInterface.connect(Postgres.Connection, cfg.host, cfg.user, cfg.password;
                                        dbname = cfg.dbname, port = cfg.port) do killer
                        DBInterface.execute(killer, "SELECT pg_terminate_backend($pid)")
                        @test timedwait(() -> only(DBInterface.execute(killer,
                            "SELECT count(*) AS n FROM pg_stat_activity WHERE pid = $pid")).n == 0, 10) == :ok
                    end
                    try
                        Postgres.transaction(() -> nothing)
                        nothing
                    catch e
                        e
                    end
                end
                @test Postgres.sqlstate(err) == "57P01"
            end

            with_test_pool() do
                first_pid = Postgres.query(@NamedTuple{pid::Int}, "SELECT pg_backend_pid() AS pid").pid
                @test Postgres.invalidate_schema!(cfg.dbname).closed_idle == 1
                @test Postgres.query(@NamedTuple{pid::Int}, "SELECT pg_backend_pid() AS pid").pid != first_pid
            end
        end
    end
end
