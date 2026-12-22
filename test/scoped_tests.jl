# Unit and live-database tests for Postgres scoped pools, typed queries,
# transactions, savepoints, snapshots, safe retries, and session timeouts.

struct _ScopedRejectsRow
    id::String
    _ScopedRejectsRow(id::String) = throw(ArgumentError("prepared statement does not exist"))
end

struct _ScopedEmptyInsideRow
    id::String
    _ScopedEmptyInsideRow(id::String) = (only(String[]); new(id))
end

_scoped_pg_error(code, message) = Postgres.API.Error("FATAL", code, message, (nothing for _ = 1:14)...)

function test_scoped_unit()
    conn_reset = ErrorException("tls read failed: unexpected TLS failure [SystemError: read: Connection reset by peer]")
    conn_timeout = ErrorException("tls read failed: unexpected TLS failure [SystemError: read: Operation timed out]")
    auth_failed = ErrorException("password authentication failed for user \"app\"")
    stale_stmt = Postgres.API.Error("ERROR", "08P01",
        "bind message supplies 1 parameters, but prepared statement \"s1\" requires 2", (nothing for _ = 1:14)...)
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
                ["2026-07-19T12:34:56", "2026-07-19T12:34:56.007", "2026-07-19T12:34:56.007008"]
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
                ["{2026-07-19T12:34:56,2026-07-19T12:34:56.007008}"]
            @test Postgres._normalize_params((Union{Durations.Timestamp{Microsecond},Nothing}[micro(7_000), nothing],)) ==
                ["{2026-07-19T12:34:56.007,NULL}"]
            @test Postgres._normalize_params((Union{Float64,Missing}[], Union{Int32,Missing}[missing, 7],
                Union{Bool,Missing}[false, missing], Union{Durations.Timestamp{Microsecond},Missing}[missing, micro(1)])) ==
                ["{}", "{NULL,7}", "{false,NULL}", "{NULL,2026-07-19T12:34:56.000001}"]
            @test Postgres.pg_date_string(Date(2026, 7, 19)) == "2026-07-19"
            @test Postgres.pg_datetime_string(micro(7_008)) == "2026-07-19T12:34:56.007008"
            @test isequal(Postgres._normalize_params((nothing, missing, true)), [missing, missing, "true"])
            @test Postgres._normalize_params(ntuple(identity, 26)) == string.(1:26)
            @test Postgres._normalize_params(Any["a", 1]) == ["a", "1"]
            @test Postgres._normalize_params(()) == Union{String,Missing}[]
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
                        (; idle_in_transaction_session_timeout_ms = -1))
                @test_throws ArgumentError Postgres.with_db_pool(() -> nothing, "localhost", "user", "password", "database"; bad...)
            end
            @test_throws ErrorException Postgres.query(Int, "SELECT 1")
            @test_throws ErrorException Postgres.current_pool()
            @test_throws ErrorException Postgres.current_connection()
        end

        @testset "retry policy" begin
            @test Postgres._is_connection_error(conn_reset)
            @test Postgres._is_connection_error(conn_timeout)
            @test Postgres._is_connection_error(EOFError())
            @test Postgres._is_connection_error(ErrorException("Broken pipe"))
            @test !Postgres._is_connection_error(auth_failed)
            @test !Postgres._is_connection_error(ErrorException("duplicate key value"))
            @test Postgres._is_connection_error(backend_killed)
            @test Postgres._is_connection_error(conn_failure)
            @test !Postgres._is_connection_error(unique_violation)

            @test Postgres._is_select("SELECT * FROM users")
            @test Postgres._is_select("\n  select 1")
            @test !Postgres._is_select("INSERT INTO users VALUES (1) RETURNING *")
            @test !Postgres._is_select("UPDATE users SET x = 1")
            @test !Postgres._is_select("WITH x AS (SELECT 1) UPDATE users SET y = 1")

            @test Postgres._should_retry(Postgres.StatementNotRun(conn_reset), "INSERT INTO t VALUES (1)")
            @test Postgres._should_retry(Postgres.StatementNotRun(conn_timeout), "SELECT 1")
            @test !Postgres._should_retry(Postgres.StatementNotRun(auth_failed), "SELECT 1")
            @test Postgres._should_retry(conn_reset, "SELECT * FROM users WHERE id = \$1")
            @test !Postgres._should_retry(conn_reset, "INSERT INTO payments VALUES (\$1)")
            @test !Postgres._should_retry(EOFError(), "UPDATE registrations SET status = 'confirmed'")
            @test !Postgres._should_retry(conn_timeout, "UPDATE registrations SET status = 'confirmed'")
            @test Postgres._should_retry(stale_stmt, "INSERT INTO t VALUES (1)")
            @test Postgres._should_retry(_scoped_pg_error("26000", "prepared statement \"s3\" does not exist"), "INSERT INTO t VALUES (1)")
            @test Postgres._should_retry(stale_row_shape, "UPDATE events SET name = 'new'")
            @test !Postgres._should_retry(_scoped_pg_error("0A000", "feature not supported"), "SELECT 1")
            @test Postgres._should_retry(backend_killed, "SELECT * FROM users")
            @test !Postgres._should_retry(backend_killed, "UPDATE users SET x = 1")
            decode_failure = TypeError(:typeassert, "", String, nothing)
            @test Postgres._should_retry(decode_failure, "SELECT * FROM users")
            @test !Postgres._should_retry(decode_failure, "INSERT INTO t VALUES (1) RETURNING *")
            @test !Postgres._should_retry(ArgumentError("prepared statement does not exist"), "INSERT INTO t VALUES (1)")
            @test !Postgres._should_retry(ErrorException("bind message supplies 1 parameters"), "INSERT INTO t VALUES (1)")
            @test !Postgres._should_retry(ErrorException("duplicate key value"), "SELECT 1")
            @test !Postgres._should_retry(auth_failed, "SELECT 1")
            @test !Postgres._should_retry(unique_violation, "SELECT 1")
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
            @test occursin("Connection reset by peer", sprint(showerror, Postgres.StatementNotRun(conn_reset)))
            @test Postgres.sqlstate(unique_violation) == "23505"
            @test Postgres.sqlstate(ErrorException("x")) === nothing
            @test Postgres.sqlstate(Postgres.StatementNotRun(_scoped_pg_error("42P01", "relation \"nope\" does not exist"))) == "42P01"
        end

        @testset "spawned reads" begin
            Postgres.with_db_pool("localhost", "user", "password", "database"; limit = 4) do
                @test fetch(Postgres.spawn_read(() -> 6 * 7, Int)) == 42
                @test_throws ArgumentError("bad id") fetch(Postgres.spawn_read(() -> throw(ArgumentError("bad id")), Int))
                release = Channel{Nothing}(2)
                held = [Postgres.spawn_read(() -> (take!(release); 1), Int) for _ in 1:2]
                third = Postgres.spawn_read(() -> 3, Int)
                @test istaskdone(third.task)
                @test !any(read -> istaskdone(read.task), held)
                failed = Postgres.spawn_read(() -> throw(ArgumentError("bad id")), Int)
                @test istaskdone(failed.task)
                @test_throws ArgumentError("bad id") fetch(failed)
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
            Postgres.execute("""
                CREATE TABLE postgres_scoped_items (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, size INT, added_at TIMESTAMPTZ NOT NULL DEFAULT now())""")
            Item = @NamedTuple{id::String, name::String, size::Union{Int,Nothing}}

            try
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
                    Postgres.transaction() do
                        read = Postgres.spawn_read(() -> throw(ArgumentError("bad id")), Int)
                        @test Postgres.query(@NamedTuple{n::Int}, "SELECT 1 AS n").n == 1
                        @test_throws ArgumentError("bad id") fetch(read)
                    end
                end

                @testset "one row or none" begin
                    @test_throws ArgumentError Postgres.query(@NamedTuple{n::Int}, "SELECT n FROM generate_series(1, 2) n")
                    @test_throws ArgumentError Postgres.query(Any, "SELECT n FROM generate_series(1, 2) n")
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
                    @test Postgres.query(@NamedTuple{n::Int}, "SELECT 7 AS n").n == 7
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
            @test Postgres.query(@NamedTuple{name::String}, "SELECT current_setting('application_name') AS name").name ==
                "postgres-scoped-test"
            @test Postgres.query(@NamedTuple{s::String, l::String, i::String}, """
                SELECT current_setting('statement_timeout') AS s,
                       current_setting('lock_timeout') AS l,
                       current_setting('idle_in_transaction_session_timeout') AS i
                """) == (s = "12345ms", l = "2345ms", i = "34567ms")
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
                pool = Postgres.current_pool()
                err = Postgres.with_db_connection() do
                    pid = Postgres.query(@NamedTuple{pid::Int}, "SELECT pg_backend_pid() AS pid").pid
                    killer = Postgres._acquire_connection(pool; forcenew = true)
                    try
                        DBInterface.execute(killer, "SELECT pg_terminate_backend($pid)")
                    finally
                        Postgres._release_connection!(pool, killer)
                    end
                    sleep(0.5)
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
