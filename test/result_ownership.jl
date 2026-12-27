# An untyped result reads every row's message into one buffer (makeresult's
# ReusedRowBuffer). The first two testsets fail if a row, or a value in it,
# shares storage with that buffer or with another row of the result; the
# third, if one buffer were shared between results read at the same time. The
# rest check that an abandoned or failed result leaves the next query on the
# connection reading its own rows.

const OWNERSHIP_N = 500
ownership_text(i) = repeat(Char(65 + i % 26), 1 + (i * 37) % 300)
ownership_bytes(i) = fill(UInt8(i % 256), 1 + (i * 53) % 200)
# row sizes go up and down through the result, so a later message lands over
# the bytes of earlier ones whichever way the buffer last moved
const OWNERSHIP_SQL = raw"""SELECT i AS n, repeat(chr(65 + i % 26), 1 + (i * 37) % 300) AS text,
                                   decode(repeat(lpad(to_hex(i % 256), 2, '0'), 1 + (i * 53) % 200), 'hex') AS bytes
                            FROM generate_series(1, 500) i ORDER BY i"""
ownership_row_ok(row, i) = row.n == i && row.text == ownership_text(i) && row.bytes == ownership_bytes(i)

# true when no two of the byte vectors share any memory
function ownership_disjoint(vs)
    spans = sort!([(UInt(pointer(v)), UInt(pointer(v)) + UInt(length(v))) for v in vs if !isempty(v)])
    return all(k -> spans[k][2] <= spans[k + 1][1], 1:length(spans) - 1)
end

function ownership_result_ok(res)
    length(res) == OWNERSHIP_N || return false
    return all(i -> ownership_row_ok(res[i], i), 1:OWNERSHIP_N)
end

function test_result_ownership(conn, cfg)
    connect(; kw...) = DBInterface.connect(Postgres.Connection, cfg.host, cfg.user, cfg.password; dbname=cfg.dbname, port=cfg.port, kw...)

    @testset "Rows 1, 2 and N keep their own values through every way of reading" begin
        stmt = DBInterface.prepare(conn, OWNERSHIP_SQL)
        for res in (DBInterface.execute(conn, OWNERSHIP_SQL), DBInterface.execute(stmt))
            held = (res[1], res[2], res[end])
            held_data = map(r -> getfield(r, :data), held)
            # indexing, iteration, Tables rows and columns, and ResultRow.data
            @test ownership_result_ok(res)
            @test all(((i, row),) -> ownership_row_ok(row, i), enumerate(res))
            @test [Tables.getcolumn(r, :text) for r in Tables.rows(res)] == ownership_text.(1:OWNERSHIP_N)
            cols = Tables.columntable(res)
            @test cols.n == 1:OWNERSHIP_N
            @test cols.text == ownership_text.(1:OWNERSHIP_N)
            @test cols.bytes == ownership_bytes.(1:OWNERSHIP_N)
            @test [getfield(r, :data)[2] for r in res] == ownership_text.(1:OWNERSHIP_N)
            # the rows held from the start still hold their own values
            @test ownership_row_ok(held[1], 1) && ownership_row_ok(held[2], 2) && ownership_row_ok(held[3], OWNERSHIP_N)
            @test held_data[1] == Any[1, ownership_text(1), ownership_bytes(1)]
            @test held_data[3] == Any[OWNERSHIP_N, ownership_text(OWNERSHIP_N), ownership_bytes(OWNERSHIP_N)]
            # every row has its own data vector, and no two byte values share memory
            @test allunique(map(r -> objectid(getfield(r, :data)), res))
            @test ownership_disjoint(cols.bytes)
        end
        DBInterface.close!(stmt)
    end

    @testset "Changing one row's values changes no other row" begin
        res = DBInterface.execute(conn, OWNERSHIP_SQL)
        getfield(res[1], :data)[2] = "changed"
        fill!(res[2].bytes, 0x00)
        push!(res[3].bytes, 0x01)
        @test res[1].text == "changed"
        @test all(==(0x00), res[2].bytes) && length(res[2].bytes) == length(ownership_bytes(2))
        @test res[3].bytes == [ownership_bytes(3); 0x01]
        @test all(i -> ownership_row_ok(res[i], i), 4:OWNERSHIP_N)
        @test res[1].bytes == ownership_bytes(1) && res[2].text == ownership_text(2)
    end

    @testset "Results read at the same time on several connections" begin
        other = connect()
        try
            # the other connection's rows are the same shape, offset by 7
            other_sql = replace(OWNERSHIP_SQL, "generate_series(1, 500) i" => "generate_series(8, 507) j(i)")
            other_ok(res) = length(res) == OWNERSHIP_N && all(k -> ownership_row_ok(res[k], k + 7), 1:OWNERSHIP_N)
            t1 = Threads.@spawn [(yield(); DBInterface.execute(conn, OWNERSHIP_SQL)) for _ in 1:15]
            t2 = Threads.@spawn [(yield(); DBInterface.execute(other, other_sql)) for _ in 1:15]
            @test all(ownership_result_ok, fetch(t1))
            @test all(other_ok, fetch(t2))
            # two cursors on two connections, read a row from each in turn
            s1 = DBInterface.prepare(conn, OWNERSHIP_SQL)
            s2 = DBInterface.prepare(other, other_sql)
            c1 = Postgres.cursor(s1; fetchsize=7)
            # a cursor left open would keep conn in its transaction for every later testset
            try
                c2 = Postgres.cursor(s2; fetchsize=5)
                try
                    got1, got2 = Any[], Any[]
                    st1, st2 = iterate(c1), iterate(c2)
                    while st1 !== nothing || st2 !== nothing
                        st1 === nothing || (push!(got1, st1[1]); st1 = iterate(c1, st1[2]))
                        st2 === nothing || (push!(got2, st2[1]); st2 = iterate(c2, st2[2]))
                    end
                    @test length(got1) == OWNERSHIP_N && all(k -> ownership_row_ok(got1[k], k), 1:OWNERSHIP_N)
                    @test length(got2) == OWNERSHIP_N && all(k -> ownership_row_ok(got2[k], k + 7), 1:OWNERSHIP_N)
                finally
                    DBInterface.close!(c2)
                end
            finally
                DBInterface.close!(c1)
            end
            DBInterface.close!(s1)
            DBInterface.close!(s2)
        finally
            DBInterface.close!(other)
        end
        # rows of 100-300 KB arrive over many socket reads, so a task waits
        # part way through a row while the others read theirs
        conns = [connect() for _ in 1:4]
        try
            wide_sql(c) = "SELECT i AS n, repeat(chr(64 + $c) || chr(96 + i), 50000 + (i * 7919) % 100000) AS text FROM generate_series(1, 12) i ORDER BY i"
            wide_ok(res, c) = length(res) == 12 && all(i -> res[i].n == i && res[i].text == repeat(string(Char(64 + c), Char(96 + i)), 50000 + (i * 7919) % 100000), 1:12)
            tasks = [Threads.@spawn [DBInterface.execute(conns[c], wide_sql(c)) for _ in 1:4] for c in 1:4]
            @test all(c -> all(res -> wide_ok(res, c), fetch(tasks[c])), 1:4)
        finally
            foreach(DBInterface.close!, conns)
        end
    end

    @testset "A result left half read, then a new query on the same connection" begin
        res = DBInterface.execute(conn, OWNERSHIP_SQL)
        seen = 0
        for (i, row) in enumerate(res)
            seen += ownership_row_ok(row, i)
            i == OWNERSHIP_N ÷ 2 && break
        end
        @test seen == OWNERSHIP_N ÷ 2
        small = DBInterface.execute(conn, "SELECT i AS n, repeat('y', i % 7) AS s FROM generate_series(1, 40) i ORDER BY i")
        @test [r.s for r in small] == [repeat('y', i % 7) for i in 1:40]
        @test ownership_result_ok(res)
        # a cursor dropped half way, then a new query on its connection
        stmt = DBInterface.prepare(conn, OWNERSHIP_SQL)
        cur = Postgres.cursor(stmt; fetchsize=50)
        half = Any[]
        for row in cur
            push!(half, row)
            length(half) == OWNERSHIP_N ÷ 2 && break
        end
        DBInterface.close!(cur)
        @test all(k -> ownership_row_ok(half[k], k), 1:OWNERSHIP_N ÷ 2)
        @test ownership_result_ok(DBInterface.execute(conn, OWNERSHIP_SQL))
        DBInterface.close!(stmt)
    end

    @testset "A result that fails part way leaves nothing for the next query" begin
        small_sql = "SELECT i AS n, repeat('y', i % 7) AS s FROM generate_series(1, 40) i ORDER BY i"
        small_ok(res) = [(r.n, r.s) for r in res] == [(i, repeat('y', i % 7)) for i in 1:40]
        fconn = connect(; reconnect=true)
        try
            DBInterface.execute(fconn, "DROP TYPE IF EXISTS ownership_mood")
            DBInterface.execute(fconn, "CREATE TYPE ownership_mood AS ENUM ('ok', 'bad', 'stop', 'fail')")
            oid = only(DBInterface.execute(fconn, "SELECT 'ownership_mood'::regtype::oid::int AS o")).o
            Postgres.register_type!(fconn, oid, String; parser=(text, registry) ->
                text == "bad" ? throw(ArgumentError("bad mood")) :
                text == "stop" ? throw(InterruptException()) :
                text == "fail" ? throw(nothing) : text)
            # wide rows first, so the buffer is larger than any row that follows
            failing(mood) = "SELECT i AS n, repeat('x', 2000 - i) AS pad, (CASE WHEN i = 40 THEN '$mood' ELSE 'ok' END)::ownership_mood AS mood FROM generate_series(1, 80) i ORDER BY i"
            # a registered parser throws on a malformed value at row 40 of 80
            @test_throws ArgumentError DBInterface.execute(fconn, failing("bad"))
            @test isopen(fconn)
            @test small_ok(DBInterface.execute(fconn, small_sql))
            @test only(DBInterface.execute(fconn, "SELECT 'ok'::ownership_mood AS m")).m == "ok"
            # an interrupt raised inside decoding, at the same row
            @test_throws InterruptException DBInterface.execute(fconn, failing("stop"))
            @test small_ok(DBInterface.execute(fconn, small_sql))
            # A thrown nothing must not silently drop the failed row, even
            # when the parser fails in a later cursor batch.
            @test_throws Nothing DBInterface.execute(fconn, failing("fail"))
            @test_throws Nothing collect(Postgres.cursor(fconn, failing("fail"); fetchsize=25))
            @test !Postgres.in_transaction(fconn)
            @test small_ok(DBInterface.execute(fconn, small_sql))
            # an interrupt delivered while the result is half read: the server
            # has sent the first rows and sleeps at row 50
            pid = fconn.pid
            task = @async try
                DBInterface.execute(fconn, "SELECT i AS n, repeat('z', 1000) AS pad, CASE WHEN i = 50 THEN pg_sleep(30)::text END AS s FROM generate_series(1, 100) i")
            catch err
                err
            end
            sleeping = timedwait(10.0; pollint=0.05) do
                only(DBInterface.execute(conn, "SELECT count(*)::int AS n FROM pg_stat_activity WHERE pid = $pid AND wait_event = 'PgSleep'")).n == 1
            end
            @test sleeping === :ok
            schedule(task, InterruptException(); error=true)
            @test fetch(task) isa InterruptException
            Postgres.cancel_query!(fconn)
            stopped = timedwait(10.0; pollint=0.05) do
                only(DBInterface.execute(conn, "SELECT count(*)::int AS n FROM pg_stat_activity WHERE pid = $pid AND state = 'active'")).n == 0
            end
            @test stopped === :ok
            # the next query reconnects and reads its own rows
            @test small_ok(DBInterface.execute(fconn, small_sql))
            # the server drops the connection at row 50 of 100
            dropped = try
                DBInterface.execute(fconn, "SELECT i AS n, repeat('w', 1000) AS pad, CASE WHEN i = 50 THEN pg_terminate_backend(pg_backend_pid())::text END AS t FROM generate_series(1, 100) i")
                nothing
            catch err
                err
            end
            @test dropped isa Postgres.API.Error && dropped.code == "57P01"
            @test small_ok(DBInterface.execute(fconn, small_sql))
            DBInterface.execute(fconn, "DROP TYPE IF EXISTS ownership_mood")
        finally
            DBInterface.close!(fconn)
        end
        # without reconnect, a dropped connection refuses the next query
        # rather than returning anything from the failed result
        plain = connect()
        try
            @test_throws Postgres.API.Error DBInterface.execute(plain, "SELECT i, repeat('w', 1000), CASE WHEN i = 50 THEN pg_terminate_backend(pg_backend_pid())::text END FROM generate_series(1, 100) i")
            @test_throws Postgres.PostgresInterfaceError DBInterface.execute(plain, small_sql)
        finally
            DBInterface.close!(plain)
        end
    end
end
