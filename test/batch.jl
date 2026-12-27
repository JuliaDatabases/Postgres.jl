# Several statements in one round trip: against a scripted server, which sees
# exactly when each message arrives, and against a real one.

# What the server gets for `n` statements: all of them, then one Sync.
function read_batch(sock)
    codes = Char[]
    while isempty(codes) || last(codes) != 'S'
        push!(codes, first(read_message(sock)))
    end
    return String(codes)
end

# One statement's replies, without the ReadyForQuery that ends its write.
int_replies(name, value) = vcat(pgmsg('1', UInt8[]), pgmsg('t', UInt8[0x00, 0x00]), row_description([(name, 23)]),
    pgmsg('2', UInt8[]), data_row([value]), pgmsg('C', vcat(Vector{UInt8}("SELECT 1"), 0x00)))

function test_batch_fake_server()
@testset "batch against a scripted server" begin
    @testset "every statement is sent before the first reply" begin
        received = Ref("")
        with_fake_server(serve_idle(sock -> begin
            received[] = read_batch(sock)
            send(sock, vcat(int_replies("a", "1"), int_replies("b", "2"), pgmsg('Z', [UInt8('I')])))
        end)) do port, accepted
            conn = execute_connection(port)
            batch = Postgres.Batch(conn)
            a = Postgres.queue!(batch, "SELECT 1 AS a")
            b = Postgres.queue!(batch, "SELECT 2 AS b")
            @test only(fetch(b)).b == 2
            @test only(fetch(a)).a == 1
            @test received[] == "PDBEPDBES"
            close(conn)
        end
    end
    @testset "multi-statement writes stay within the wire budget" begin
        sizes = Int[]
        with_fake_server(serve_idle(sock -> begin
            read_unnamed_segment(sock)
            reply = no_data_replies("BEGIN")
            reply[end] = UInt8('T')
            send(sock, reply)
            bytes = 0
            while true
                code, body = read_message(sock)
                bytes += 5 + length(body)
                if code == 'P'
                    send(sock, pgmsg('1', UInt8[]))
                elseif code == 'D'
                    send(sock, vcat(pgmsg('t', vcat(be16(1), be32(25))), pgmsg('n', UInt8[])))
                elseif code == 'B'
                    send(sock, pgmsg('2', UInt8[]))
                elseif code == 'E'
                    send(sock, pgmsg('C', vcat(codeunits("INSERT 0 1"), 0x00)))
                elseif code == 'S'
                    push!(sizes, bytes)
                    bytes = 0
                    send(sock, pgmsg('Z', [UInt8('T')]))
                elseif code == 'X'
                    return
                else
                    error("unexpected message $code")
                end
            end
        end)) do port, accepted
            conn = execute_connection(port)
            DBInterface.execute(conn, "BEGIN")
            batch = Postgres.Batch(conn; prepare=true)
            for i in 1:100
                Postgres.queue!(batch, raw"INSERT INTO t VALUES ($1)", (repeat("é", 100),))
            end
            Postgres.run!(batch)
            @test length(sizes) == 2
            @test maximum(sizes) <= Postgres.MAX_BATCH_WRITE_BYTES
            close(conn)
        end
    end
    @testset "large Bind follows the description, even for one statement" begin
        received = String[]
        with_fake_server(serve_idle(sock -> begin
            read_message(sock) == ('Q', vcat(codeunits("BEGIN"), 0x00)) || error("expected BEGIN")
            send(sock, vcat(pgmsg('C', vcat(codeunits("BEGIN"), 0x00)), pgmsg('Z', [UInt8('T')])))
            push!(received, read_batch(sock))
            last(received) == "PDS" || error("expected a separate Describe before Bind")
            send(sock, vcat(pgmsg('1', UInt8[]), pgmsg('t', vcat(be16(1), be32(25))),
                            row_description([("n", 23)]), pgmsg('Z', [UInt8('T')])))
            push!(received, read_batch(sock))
            send(sock, vcat(pgmsg('2', UInt8[]), data_row(["100000"]),
                            pgmsg('C', vcat(codeunits("SELECT 1"), 0x00)), pgmsg('Z', [UInt8('T')])))
            read_message(sock) == ('Q', vcat(codeunits("COMMIT"), 0x00)) || error("expected COMMIT")
            send(sock, vcat(pgmsg('C', vcat(codeunits("COMMIT"), 0x00)), pgmsg('Z', [UInt8('I')])))
        end)) do port, accepted
            conn = execute_connection(port)
            batch = Postgres.Batch(conn)
            n = Postgres.queue!(batch, raw"SELECT length($1::text) AS n", (repeat("v", 100_000),))
            @test only(fetch(n)).n == 100_000
            @test received == ["PDS", "BES"]
            @test !conn.server_in_transaction
            close(conn)
        end
    end
    @testset "an incomplete error response or invalid command tag ends the session" begin
        for failure in (error_response("ERROR", "22012", "division by zero"),
                        vcat(pgmsg('1', UInt8[]), pgmsg('t', be16(0)), pgmsg('n', UInt8[]),
                             pgmsg('2', UInt8[]), pgmsg('C', UInt8[0x49]), pgmsg('Z', [UInt8('T')])))
            with_fake_server(serve_idle(sock -> begin
                read_unnamed_segment(sock)
                reply = no_data_replies("BEGIN")
                reply[end] = UInt8('T')
                send(sock, reply)
                read_batch(sock)
                send(sock, failure)
                close(sock)
            end)) do port, accepted
                conn = execute_connection(port; reconnect=true)
                DBInterface.execute(conn, "BEGIN")
                @test conn.server_in_transaction
                batch = Postgres.Batch(conn)
                result = Postgres.queue!(batch, "SELECT 1/0")
                err = connect_err(() -> Postgres.run!(batch))
                @test err isa Postgres.Error
                @test !isopen(conn)
                @test !conn.server_in_transaction
                @test connect_err(() -> fetch(result)) === err
                @test accepted[] == 1
            end
        end
    end
    @testset "connection lost after the first statement's replies" begin
        with_fake_server(serve_idle(sock -> begin
            read_batch(sock)
            send(sock, int_replies("a", "1"))
            close(sock)
        end)) do port, accepted
            conn = execute_connection(port)
            batch = Postgres.Batch(conn)
            a = Postgres.queue!(batch, "SELECT 1 AS a")
            b = Postgres.queue!(batch, "SELECT 2 AS b")
            # nobody knows whether the batch took effect, so neither result counts
            @test connect_err(() -> fetch(a)) isa EOFError
            @test connect_err(() -> fetch(b)) isa EOFError
            @test !isopen(conn)
        end
    end
    @testset "a reply out of order" begin
        with_fake_server(serve_idle(sock -> begin
            read_batch(sock)
            send(sock, vcat(pgmsg('2', UInt8[]), pgmsg('Z', [UInt8('I')])))
        end)) do port, accepted
            conn = execute_connection(port)
            batch = Postgres.Batch(conn)
            result = Postgres.queue!(batch, "SELECT 1 AS a")
            err = connect_err(() -> fetch(result))
            @test err isa Postgres.Error
            @test occursin("unexpected message type", err.message)
            @test !isopen(conn)
        end
    end
end
end

struct BatchItem
    id::Int
    name::String
end

function test_batch(cfg)
    connect(; kw...) = DBInterface.connect(Postgres.Connection, cfg.host, cfg.user, cfg.password;
                                           dbname=cfg.dbname, port=cfg.port, kw...)
    scalar(conn, sql) = first(only(DBInterface.execute(conn, sql)))
    server_statements(conn) = scalar(conn, "SELECT count(*)::int FROM pg_prepared_statements")
@testset "Batch" begin
    @testset "results" begin
        conn = connect()
        batch = Postgres.Batch(conn)
        created = Postgres.queue!(batch, "CREATE TEMP TABLE batch_items (id int PRIMARY KEY, name text)")
        added = Postgres.queue!(batch, raw"INSERT INTO batch_items VALUES ($1, $2), ($3, $4)", (1, "one", 2, "two"))
        items = Postgres.queue!(batch, "SELECT id, name FROM batch_items ORDER BY id", nothing, Vector{BatchItem})
        item = Postgres.queue!(batch, raw"SELECT id, name FROM batch_items WHERE id = $1", [2], BatchItem)
        none = Postgres.queue!(batch, "SELECT id, name FROM batch_items WHERE false", (), Vector{BatchItem})
        missing_name = Postgres.queue!(batch, raw"SELECT $1::text AS name", (nothing,))
        empty_sql = Postgres.queue!(batch, "")
        @test isopen(batch)
        @test sprint(show, batch) == "Postgres.Batch(7 statements, not run)"
        @test sprint(show, item) == "Postgres.BatchResult{BatchItem}(\"SELECT id, name FROM batch_items WHERE id = \\\$1\")"
        # statements run in the order they were queued, whichever is fetched first
        @test fetch(item) == BatchItem(2, "two")
        @test !isopen(batch)
        @test sprint(show, batch) == "Postgres.Batch(7 statements, run)"
        @test @inferred(fetch(items)) == [BatchItem(1, "one"), BatchItem(2, "two")]
        @test fetch(items) == [BatchItem(1, "one"), BatchItem(2, "two")]
        @test fetch(none) == BatchItem[]
        @test Postgres.command_tag(fetch(created)) == "CREATE TABLE"
        @test Postgres.rows_affected(fetch(added)) == 2
        @test only(fetch(missing_name)).name === missing
        @test isempty(fetch(empty_sql))
        @test Postgres.run!(batch) === batch
        @test_throws ArgumentError Postgres.queue!(batch, "SELECT 1")
        @test Postgres.run!(Postgres.Batch(conn)) isa Postgres.Batch
        close(conn)
    end
    @testset "closing a batch" begin
        conn = connect()
        batch = Postgres.Batch(conn)
        one = Postgres.queue!(batch, "SELECT 1 AS n")
        fetch(one)
        close(batch) # changes nothing once it has run
        @test only(fetch(one)).n == 1
        DBInterface.execute(conn, "CREATE TEMP TABLE batch_closed (id int)")
        batch = Postgres.Batch(conn)
        added = Postgres.queue!(batch, raw"INSERT INTO batch_closed VALUES ($1)", (1,))
        close(batch)
        @test isempty(added.statement.params)
        @test !isopen(batch)
        for use in (() -> fetch(added), () -> Postgres.run!(batch))
            err = connect_err(use)
            @test err isa Postgres.PostgresInterfaceError
            @test occursin("closed before it ran", err.msg)
        end
        @test_throws ArgumentError Postgres.queue!(batch, "SELECT 1")
        @test scalar(conn, "SELECT count(*)::int FROM batch_closed") == 0
        close(conn)
    end
    @testset "a failed statement undoes the batch" begin
        conn = connect()
        DBInterface.execute(conn, "CREATE TEMP TABLE batch_undo (id int PRIMARY KEY)")
        batch = Postgres.Batch(conn)
        added = Postgres.queue!(batch, "INSERT INTO batch_undo VALUES (1)")
        failed = Postgres.queue!(batch, "INSERT INTO batch_undo VALUES (1)")
        skipped = Postgres.queue!(batch, "INSERT INTO batch_undo VALUES (2)")
        err = connect_err(() -> fetch(added))
        @test err isa Postgres.Error
        @test err.code == "23505"
        @test connect_err(() -> fetch(failed)) === err
        @test connect_err(() -> fetch(skipped)) === err
        @test connect_err(() -> Postgres.run!(batch)) === err
        @test scalar(conn, "SELECT count(*)::int FROM batch_undo") == 0
        @test !conn.server_in_transaction
        close(conn)
    end
    @testset "inside a transaction" begin
        conn = connect()
        DBInterface.execute(conn, "CREATE TEMP TABLE batch_tx (id int PRIMARY KEY)")
        Postgres.transaction(conn) do tx
            batch = Postgres.Batch(tx)
            Postgres.queue!(batch, "INSERT INTO batch_tx VALUES (1)")
            total = Postgres.queue!(batch, "SELECT count(*)::int AS n FROM batch_tx")
            @test only(fetch(total)).n == 1
            @test conn.server_in_transaction
            # an error can be undone with a savepoint, as after a single statement
            err = connect_err() do
                Postgres.transaction(tx) do nested
                    batch = Postgres.Batch(nested)
                    Postgres.queue!(batch, "INSERT INTO batch_tx VALUES (2)")
                    fetch(Postgres.queue!(batch, "INSERT INTO batch_tx VALUES (1)"))
                end
            end
            @test err.code == "23505"
            @test scalar(tx, "SELECT count(*)::int FROM batch_tx") == 1
        end
        @test scalar(conn, "SELECT count(*)::int FROM batch_tx") == 1
        # the driver follows a transaction that the batch itself opens or ends
        batch = Postgres.Batch(conn)
        Postgres.queue!(batch, "BEGIN")
        Postgres.queue!(batch, "SELECT 1/0")
        @test connect_err(() -> Postgres.run!(batch)).code == "22012"
        @test conn.server_in_transaction
        batch = Postgres.Batch(conn)
        Postgres.queue!(batch, "ROLLBACK")
        Postgres.run!(batch)
        @test !conn.server_in_transaction
        close(conn)
    end
    @testset "more than one write" begin
        conn = connect()
        DBInterface.execute(conn, "CREATE TEMP TABLE batch_large (id int PRIMARY KEY, value text)")
        value = repeat("v", 3_000)
        # Each reply is far larger than what the connection can hold, and there are more
        # statements than fit in one write.
        batch = Postgres.Batch(conn)
        results = [Postgres.queue!(batch, raw"SELECT $1::int AS id, repeat($2, 100) AS name", (i, value), BatchItem)
                   for i in 1:20]
        @test all(i -> fetch(results[i]) == BatchItem(i, repeat(value, 100)), 1:20)
        # one statement larger than a whole write
        large = repeat("x", 100_000)
        batch = Postgres.Batch(conn)
        Postgres.queue!(batch, raw"INSERT INTO batch_large VALUES (1, $1)", (large,))
        total = Postgres.queue!(batch, "SELECT length(value) AS n FROM batch_large")
        @test only(fetch(total)).n == 100_000
        # still all or nothing
        batch = Postgres.Batch(conn)
        for id in (2, 3, 4, 5, 6, 7, 1)
            Postgres.queue!(batch, raw"INSERT INTO batch_large VALUES ($1, $2)", (id, value))
        end
        @test connect_err(() -> Postgres.run!(batch)).code == "23505"
        @test scalar(conn, "SELECT count(*)::int FROM batch_large") == 1
        @test !Postgres.in_transaction(conn)
        close(conn)
    end
    @testset "prepared statements" begin
        conn = connect(statement_cache_maxsize=3)
        cached() = sort!(collect(keys(Postgres.get_cached_statements(conn))))
        run_prepared(sqls...) = begin
            batch = Postgres.Batch(conn; prepare=true)
            results = [Postgres.queue!(batch, sql) for sql in sqls]
            [first(only(fetch(result))) for result in results]
        end
        # the same SQL twice in one batch is one prepared statement
        @test run_prepared("SELECT 1", "SELECT 2", "SELECT 1") == [1, 2, 1]
        @test cached() == ["SELECT 1", "SELECT 2"]
        @test server_statements(conn) == 2
        # a full cache gives up the statement used longest ago, but none that the batch runs
        @test run_prepared("SELECT 3", "SELECT 1") == [3, 1]
        @test run_prepared("SELECT 4", "SELECT 1", "SELECT 3") == [4, 1, 3]
        @test cached() == ["SELECT 1", "SELECT 3", "SELECT 4"]
        @test server_statements(conn) == 3
        # what does not fit in the cache runs unnamed
        @test run_prepared("SELECT 5", "SELECT 6", "SELECT 7", "SELECT 8", "SELECT 5") == [5, 6, 7, 8, 5]
        @test cached() == ["SELECT 5", "SELECT 6", "SELECT 7"]
        @test server_statements(conn) == 3
        # The last use of 5 makes 6 the oldest. The server never reaches
        # the Close for 7, so that name is still valid after the error.
        batch = Postgres.Batch(conn; prepare=true)
        Postgres.queue!(batch, "SELECT 1/0")
        Postgres.queue!(batch, "SELECT 9")
        @test connect_err(() -> Postgres.run!(batch)).code == "22012"
        @test cached() == ["SELECT 1/0", "SELECT 5", "SELECT 7"]
        @test server_statements(conn) == 3
        @test run_prepared("SELECT 5", "SELECT 7") == [5, 7]
        # a handle and a batch share the cached statement
        handle = DBInterface.prepare(conn, "SELECT 5")
        @test run_prepared("SELECT 5") == [5]
        @test first(only(DBInterface.execute(handle))) == 5
        @test server_statements(conn) == 3
        close(conn)

        conn = connect(statement_cache_maxsize=2)
        @test run_prepared("SELECT 1", "SELECT 2") == [1, 2]
        original = Postgres.get_cached_statements(conn)["SELECT 1"].name
        # The second group needs the oldest statement. Keep its server
        # name and evict the other one instead, even across a Sync.
        large_sql = "SELECT 3 " * repeat(" ", Postgres.MAX_BATCH_WRITE_BYTES)
        @test run_prepared(large_sql, "SELECT 1") == [3, 1]
        @test Postgres.get_cached_statements(conn)["SELECT 1"].name == original
        @test cached() == ["SELECT 1", large_sql]
        @test run_prepared("SELECT 4") == [4]
        @test cached() == ["SELECT 1", "SELECT 4"]
        @test server_statements(conn) == 2
        close(conn)

        conn = connect(statement_cache_maxsize=0)
        @test run_prepared("SELECT 1", "SELECT 2") == [1, 2]
        @test server_statements(conn) == 0
        close(conn)
    end
    @testset "an error after Bind does not invalidate the prepared statement" begin
        conn = connect(statement_cache_maxsize=1)
        sql = raw"DO $$ BEGIN RAISE EXCEPTION 'inner statement missing' USING ERRCODE = '26000'; END $$"
        for _ in 1:2
            batch = Postgres.Batch(conn; prepare=true)
            result = Postgres.queue!(batch, sql)
            @test connect_err(() -> fetch(result)).code == "26000"
            @test haskey(Postgres.get_cached_statements(conn), sql)
            @test server_statements(conn) == 1
        end
        close(conn)
    end
    @testset "a cached statement whose columns changed" begin
        conn = connect()
        DBInterface.execute(conn, "CREATE TEMP TABLE batch_ddl (a int)")
        DBInterface.execute(conn, "INSERT INTO batch_ddl VALUES (1)")
        run_star() = begin
            batch = Postgres.Batch(conn; prepare=true)
            Postgres.queue!(batch, "SELECT 1")
            only(fetch(Postgres.queue!(batch, "SELECT * FROM batch_ddl")))
        end
        @test run_star().a == 1
        DBInterface.execute(conn, "ALTER TABLE batch_ddl ADD COLUMN b text DEFAULT 'new'")
        @test connect_err(run_star).code == "0A000"
        @test run_star().b == "new"
        close(conn)
    end
    @testset "parameters" begin
        conn = connect()
        DBInterface.execute(conn, "CREATE TEMP TABLE batch_params (id int)")
        two = raw"INSERT INTO batch_params VALUES ($1), ($2)"
        add_two(params; prepare) = begin
            batch = Postgres.Batch(conn; prepare)
            Postgres.queue!(batch, "INSERT INTO batch_params VALUES (0)")
            Postgres.queue!(batch, two, params)
            connect_err(() -> Postgres.run!(batch))
        end
        @test add_two((1,); prepare=false).code == "08P01"
        for _ in 1:2 # the server counts them the first time, the driver after that
            err = add_two((1,); prepare=true)
            @test err isa Postgres.PostgresInterfaceError
            @test occursin("number of parameters provided (1) does not match number of placeholders (2)", err.msg)
        end
        @test scalar(conn, "SELECT count(*)::int FROM batch_params") == 0
        batch = Postgres.Batch(conn)
        @test_throws Postgres.PostgresInterfaceError Postgres.queue!(batch, "SELECT 1\0")
        @test_throws Postgres.PostgresInterfaceError Postgres.queue!(batch, "SELECT 1", fill(1, 65_536))
        @test isempty(batch.statements)
        # the caller's own vector is left alone, and the batch keeps no copy
        params = Union{String, Missing}["kept"]
        kept = Postgres.queue!(batch, raw"SELECT $1 AS value", params)
        @test only(fetch(kept)).value == "kept"
        @test params == ["kept"]
        @test isempty(only(batch.statements).params)
        close(conn)
    end
    @testset "a row that cannot be decoded" begin
        conn = connect()
        batch = Postgres.Batch(conn)
        bad = Postgres.queue!(batch, "SELECT 'x' AS id, 'one' AS name", nothing, BatchItem)
        good = Postgres.queue!(batch, "SELECT 2 AS id, 'two' AS name", nothing, BatchItem)
        @test_throws Exception fetch(bad)
        @test fetch(good) == BatchItem(2, "two")
        @test isopen(conn)
        @test scalar(conn, "SELECT 3") == 3
        close(conn)
    end
    @testset "COPY closes the connection" begin
        for sql in ("COPY batch_copy FROM STDIN", "COPY (SELECT 1) TO STDOUT")
            conn = connect()
            DBInterface.execute(conn, "CREATE TEMP TABLE batch_copy (id int)")
            batch = Postgres.Batch(conn)
            Postgres.queue!(batch, sql)
            Postgres.queue!(batch, "SELECT 1")
            err = connect_err(() -> Postgres.run!(batch))
            @test err isa Postgres.PostgresInterfaceError
            @test occursin("COPY cannot run in a batch", err.msg)
            @test !isopen(conn)
        end
    end
    @testset "messages between the replies" begin
        conn = connect(style=LoggingStyle())
        NOTICE_SEEN[] = false
        batch = Postgres.Batch(conn)
        Postgres.queue!(batch, "SET TIME ZONE 'Asia/Tokyo'")
        Postgres.queue!(batch, "DO \$\$ BEGIN RAISE NOTICE 'from a batch'; END \$\$")
        one = Postgres.queue!(batch, "SELECT 1 AS one")
        @test only(fetch(one)).one == 1
        @test Postgres.get_server_parameter(conn, "TimeZone") == "Asia/Tokyo"
        @test NOTICE_SEEN[]
        close(conn)
    end
    @testset "query log" begin
        conn = connect(style=LoggingStyle())
        empty!(LOGGED_EVENTS)
        batch = Postgres.Batch(conn)
        Postgres.queue!(batch, raw"SELECT $1::int", (1,))
        Postgres.queue!(batch, "SELECT 2")
        Postgres.run!(batch)
        Postgres.run!(batch)
        @test [(e.event, e.info.sql, e.info.params, e.info.success) for e in LOGGED_EVENTS] ==
              [(:batch, raw"SELECT $1::int", ["1"], true), (:batch, "SELECT 2", [], true)]
        empty!(LOGGED_EVENTS)
        batch = Postgres.Batch(conn)
        Postgres.queue!(batch, "SELECT 1/0")
        @test_throws Postgres.Error Postgres.run!(batch)
        @test only(LOGGED_EVENTS).info.error.code == "22012"
        close(conn)
    end
    @testset "a lost connection" begin
        for reconnect in (false, true)
            conn = connect(; reconnect)
            batch = Postgres.Batch(conn)
            one = Postgres.queue!(batch, "SELECT 1 AS one")
            close(conn.socket)
            if reconnect
                @test only(@test_logs (:warn, r"reconnected") fetch(one)).one == 1
            else
                @test_throws Postgres.PostgresInterfaceError fetch(one)
            end
            close(conn)
        end
    end
    @testset "tasks sharing a batch" begin
        conn = connect()
        batch = Postgres.Batch(conn)
        results = [Postgres.queue!(batch, raw"SELECT $1::int AS n", (i,)) for i in 1:20]
        tasks = [Threads.@spawn only(fetch(result)).n for result in results]
        @test fetch.(tasks) == 1:20
        close(conn)
    end
end
end
