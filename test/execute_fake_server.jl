# Execute against a scripted server: the connection failing before the
# replies to Parse/Describe/Bind arrive. A live server does not flush those
# replies until Execute finishes, so a connection lost during a long statement
# fails here. Reuses the fake-server helpers from gssapi.jl and
# isvalid_fake_server.jl.

# Read a Parse/Describe/Bind/Execute/Sync segment, named or unnamed.
function read_unnamed_segment(sock)
    types = Char[first(read_message(sock)) for _ in 1:5]
    types == ['P', 'D', 'B', 'E', 'S'] || error("fake server: unexpected segment $types")
    return
end

# the replies to one unnamed statement with no parameters and no result columns
no_data_replies(tag) = vcat(pgmsg('1', UInt8[]), pgmsg('t', UInt8[0x00, 0x00]), pgmsg('n', UInt8[]),
                            pgmsg('2', UInt8[]), pgmsg('C', vcat(Vector{UInt8}(tag), 0x00)), pgmsg('Z', [UInt8('I')]))

# the replies to one unnamed statement returning `rows` of text-format `cols`
# ((name, oid) pairs); without `complete`, the stream stops after the rows
be16(x::Integer) = reinterpret(UInt8, [hton(Int16(x))])
row_description(cols) = pgmsg('T', vcat(be16(length(cols)),
    [vcat(Vector{UInt8}(name), 0x00, be32(0), be16(0), be32(oid), be16(-1), be32(-1), be16(0)) for (name, oid) in cols]...))
data_row(values) = pgmsg('D', vcat(be16(length(values)),
    [value === nothing ? be32(-1) : vcat(be32(sizeof(value)), Vector{UInt8}(value)) for value in values]...))
rows_replies(cols, rows; complete=true) = vcat(pgmsg('1', UInt8[]), pgmsg('t', UInt8[0x00, 0x00]), row_description(cols),
    pgmsg('2', UInt8[]), [data_row(row) for row in rows]...,
    complete ? vcat(pgmsg('C', vcat(Vector{UInt8}("SELECT $(length(rows))"), 0x00)), pgmsg('Z', [UInt8('I')])) : UInt8[])

execute_connection(port; reconnect=false) = Postgres.Connection(host="127.0.0.1", port=port, user="u", dbname="db",
                                                               sslmode="disable", gssencmode="disable", reconnect=reconnect)

function consume_rows(f, conn)
    Base.@lock conn.lock begin
        ex = Postgres.exec_sql!(conn, "SELECT", nothing, false, false)
        StructUtils.applyeach(conn.style, f, ex)
    end
end

function test_execute_fake_server()
@testset "execute against a scripted server" begin
    @testset "consumer failures drain to ReadyForQuery" begin
        rows = rows_replies([("v", 23)], [("1",), ("2",)])
        part = rows_replies([("v", 23)], [("1",), ("2",)]; complete=false)
        failure = error_response("ERROR", "22012", "division by zero")
        with_fake_server(serve_idle(sock -> begin
            read_unnamed_segment(sock)
            send(sock, rows)
            read_unnamed_segment(sock)
            send(sock, vcat(part, failure, pgmsg('Z', [UInt8('I')])))
            read_unnamed_segment(sock)
            send(sock, rows)
            read_unnamed_segment(sock)
            send(sock, vcat(part, failure))
            close(sock)
        end)) do port, accepted
            conn = execute_connection(port)
            function fail_on_first_row()
                seen = Int[]
                try
                    consume_rows(conn) do i, row
                        push!(seen, i)
                        # A thrown value can itself be nothing.
                        throw(nothing)
                    end
                    return :no_exception
                catch err
                    return err
                finally
                    @test seen == [1]
                end
            end
            @test fail_on_first_row() === nothing
            @test isopen(conn)
            # A server error takes precedence over the conversion failure.
            err = fail_on_first_row()
            @test err isa Postgres.API.Error && err.code == "22012"
            @test [r.v for r in DBInterface.execute(conn, "SELECT")] == [1, 2]
            # Without a final ReadyForQuery, keep the server error and close.
            err = fail_on_first_row()
            @test err isa Postgres.API.Error && err.code == "22012"
            @test !isopen(conn)
        end
    end

    @testset "an incomplete row never reaches the consumer" begin
        partial = rows_replies([("v", 23)], [("12",)]; complete=false)
        for reuse in (false, true)
            with_fake_server(serve_idle(sock -> begin
                read_unnamed_segment(sock)
                send(sock, partial[1:end-1])
            end)) do port, accepted
                conn = execute_connection(port)
                seen = Int[]
                callback = (i, row) -> push!(seen, i)
                consumer = reuse ? Postgres.API.ReusedRowBuffer(callback) : callback
                @test_throws EOFError consume_rows(consumer, conn)
                @test isempty(seen)
                @test !isopen(conn)
            end
        end
    end

    @testset "protocol reads take buffered input" begin
        big = fill(0x2a, 20_000) # larger than the read-ahead buffer
        with_fake_server((sock, n) -> begin
            send(sock, vcat(pgmsg('Z', [UInt8('I')]), pgmsg('d', big), pgmsg('Z', [UInt8('T')])))
        end) do port, accepted
            io = Postgres.API.BufferedConn(Postgres.API.connectsocket("127.0.0.1", port, Int64(0)))
            sleep(0.2) # let the whole burst reach the socket
            @test Postgres.API.readheader(io) == (UInt8('Z'), 1)
            # one transport read fetched more than the 5-byte header
            @test bytesavailable(io) > 0
            @test read(io, UInt8) == UInt8('I')
            @test Postgres.API.readheader(io) == (UInt8('d'), length(big))
            @test Postgres.API.readbody(io, length(big)) == big
            @test Postgres.API.readheader(io) == (UInt8('Z'), 1)
            @test read(io, UInt8) == UInt8('T')
            @test_throws EOFError read(io, UInt8)
            close(io)
        end
    end
    @testset "a message header split across transport reads" begin
        msg = pgmsg('d', UInt8[1, 2, 3])
        with_fake_server((sock, n) -> foreach(b -> (send(sock, [b]); sleep(0.02)), msg)) do port, accepted
            io = Postgres.API.BufferedConn(Postgres.API.connectsocket("127.0.0.1", port, Int64(0)))
            @test Postgres.API.readheader(io) == (UInt8('d'), 3)
            @test Postgres.API.readbody(io, 3) == UInt8[1, 2, 3]
            @test_throws EOFError read(io, Int32)
            close(io)
        end
    end
    # the replies the server gets out before the connection is lost
    described = vcat(pgmsg('1', UInt8[]), pgmsg('t', UInt8[0x00, 0x00]), pgmsg('n', UInt8[]))
    partial_replies = (
        "before ParseComplete" => UInt8[],
        "before ParameterDescription" => pgmsg('1', UInt8[]),
        "before BindComplete" => described,
    )
    for (label, sent) in partial_replies, prepare in (false, true)
        @testset "connection lost $label, prepare=$prepare" begin
            with_fake_server(serve_idle(sock -> begin
                read_unnamed_segment(sock)
                isempty(sent) || send(sock, sent)
                close(sock)
            end)) do port, accepted
                conn = execute_connection(port)
                err = connect_err(() -> DBInterface.execute(conn, "SELECT pg_sleep(\$1)", [60]; prepare))
                @test err isa EOFError
                # the stream position is unknown: the socket must not be reused
                @test !isopen(conn)
                err = connect_err(() -> DBInterface.execute(conn, "SELECT 1"))
                @test err isa Postgres.PostgresInterfaceError
                @test occursin("closed or disconnected", errtext(err))
            end
        end
    end

    for prepare in (false, true)
        @testset "lost execution is not replayed, prepare=$prepare" begin
            handler = function (sock, n)
                serve_idle(sock -> begin
                    read_unnamed_segment(sock)
                    if n == 1
                        # Lose the named statement after the client cached it.
                        prepare && send(sock, described)
                        close(sock)
                    else
                        send(sock, no_data_replies("DO"))
                        drain(sock)
                    end
                end)(sock, n)
            end
            with_fake_server(handler) do port, accepted
                conn = execute_connection(port; reconnect=true)
                sql = raw"DO $$ BEGIN END $$"
                @test connect_err(() -> DBInterface.execute(conn, sql; prepare)) isa EOFError
                @test !isopen(conn)
                @test accepted[] == 1
                result = @test_logs (:warn, r"reconnected") DBInterface.execute(conn, sql; prepare)
                @test Postgres.command_tag(result) == "DO"
                @test accepted[] == 2
                @test isopen(conn)
                close(conn)
            end
        end
    end

    @testset "cancel after an interrupt closed the socket" begin
        # An InterruptException that lands mid-statement closes the socket (the
        # stream position is unknown) and leaves the statement running on the
        # server. The cancel needs only the pid and key the connection holds.
        segment_read = Base.Event()
        cancels = Tuple{Int32, Int32, Int32}[]
        handler = function (sock, n)
            if n == 1
                serve_idle(sock -> begin
                    read_unnamed_segment(sock)
                    notify(segment_read)
                    drain(sock)
                end)(sock, n)
            else
                code, body = read_request(sock)
                push!(cancels, (code, rd32(body[1:4]), rd32(body[5:8])))
            end
        end
        with_fake_server(handler) do port, accepted
            conn = execute_connection(port)
            task = @async connect_err(() -> DBInterface.execute(conn, "SELECT pg_sleep(60)"))
            wait(segment_read)
            schedule(task, InterruptException(); error=true)
            @test fetch(task) isa InterruptException
            @test !isopen(conn)
            Postgres.cancel_query!(conn)
            @test timedwait(() -> !isempty(cancels), 5.0) === :ok
            # the pid and key the fake server sent in BackendKeyData
            @test cancels == [(CANCEL_REQUEST, Int32(4242), Int32(777))]
            @test accepted[] == 2
        end
    end

    @testset "a server error before ParseComplete keeps the connection" begin
        with_fake_server(serve_idle(sock -> begin
            read_unnamed_segment(sock)
            send(sock, vcat(error_response("ERROR", "42601", "syntax error"), pgmsg('Z', [UInt8('I')])))
            read_unnamed_segment(sock)
            send(sock, no_data_replies("DO"))
            drain(sock)
        end)) do port, accepted
            conn = execute_connection(port)
            err = connect_err(() -> DBInterface.execute(conn, "SELEC 1"))
            @test err isa Postgres.API.Error
            @test err.code == "42601"
            @test isopen(conn)
            @test Postgres.command_tag(DBInterface.execute(conn, "DO \$\$ BEGIN END \$\$")) == "DO"
            @test accepted[] == 1
            close(conn)
        end
    end

    @testset "failed Describe releases the parsed statement" begin
        for explicit in (false, true)
            with_fake_server(serve_idle(sock -> begin
                _, body = read_message(sock)
                name = first(split(String(body), '\0'))
                for _ in 1:(explicit ? 2 : 4)
                    read_message(sock)
                end
                send(sock, vcat(pgmsg('1', UInt8[]), error_response("ERROR", "57014", "cancelled"),
                                pgmsg('Z', [UInt8('I')])))
                read_message(sock) == ('C', vcat(UInt8('S'), Vector{UInt8}(name), 0x00)) ||
                    error("fake server: expected Close of the parsed statement")
                first(read_message(sock)) == 'S' || error("fake server: expected Sync")
                send(sock, vcat(pgmsg('3', UInt8[]), pgmsg('Z', [UInt8('I')])))
                read_unnamed_segment(sock)
                send(sock, no_data_replies("DO"))
                drain(sock)
            end)) do port, accepted
                conn = execute_connection(port)
                err = connect_err(() -> explicit ? DBInterface.prepare(conn, "SELECT 1") :
                                  DBInterface.execute(conn, "SELECT 1"; prepare=true))
                @test err isa Postgres.API.Error && err.code == "57014"
                @test isempty(Postgres.get_cached_statements(conn))
                @test Postgres.command_tag(DBInterface.execute(conn, "DO")) == "DO"
                close(conn)
            end
        end
    end

    @testset "cancellation at Bind preserves the error and asynchronous messages" begin
        style = RecordingStyle()
        with_fake_server(serve_idle(sock -> begin
            read_unnamed_segment(sock)
            send(sock, vcat(described, error_response("ERROR", "57014", "cancelled"),
                            param_status("application_name", "restored"),
                            notification_msg(77, "chan", "after error"), pgmsg('Z', [UInt8('I')])))
            drain(sock)
        end)) do port, accepted
            conn = fake_connection(port, style)
            # The extra parameter must not hide a different server error.
            err = connect_err(() -> DBInterface.execute(conn, "DO", (1,); prepare=true))
            @test err isa Postgres.API.Error && err.code == "57014"
            @test Postgres.get_server_parameter(conn, "application_name") == "restored"
            @test only(style.notifications).payload == "after error"
            @test isopen(conn)
            close(conn)
        end
    end

    @testset "malformed notification during prepare closes the stream" begin
        with_fake_server(serve_idle(sock -> begin
            for _ in 1:3
                read_message(sock)
            end
            send(sock, pgmsg('A', UInt8[1]))
            drain(sock)
        end)) do port, accepted
            conn = execute_connection(port)
            @test_throws Postgres.API.Error DBInterface.prepare(conn, "SELECT 1")
            @test !isopen(conn)
            close(conn)
        end
    end

    # Every segment is one round trip: the client waits for its replies.
    @testset "execute with prepare=true prepares and runs in one round trip" begin
        segments = Vector{Char}[]
        statements = String[]
        closed = String[]
        # read one segment, up to its Sync, and note the statement it names
        function read_segment(sock)
            types = Char[]
            while isempty(types) || last(types) != 'S'
                type, body = read_message(sock)
                push!(types, type)
                strings = split(String(copy(body)), '\0')
                type == 'P' && push!(statements, strings[1])
                type == 'D' && strings[1] != "S" * last(statements) &&
                    error("fake server: unexpected Describe target")
                type == 'B' && push!(statements, strings[2])
                type == 'C' && push!(closed, strings[1][2:end])
            end
            push!(segments, types)
            return
        end
        bound = vcat(pgmsg('2', UInt8[]), pgmsg('C', Vector{UInt8}("DO\0")), pgmsg('Z', [UInt8('I')]))
        with_fake_server(serve_idle(sock -> begin
            read_segment(sock)
            send(sock, no_data_replies("DO"))
            read_segment(sock)
            send(sock, bound)
            # a Bind that fails leaves the statement prepared
            read_segment(sock)
            send(sock, vcat(pgmsg('1', UInt8[]), pgmsg('t', UInt8[0x00, 0x00]), pgmsg('n', UInt8[]),
                            error_response("ERROR", "22P02", "invalid input syntax"), pgmsg('Z', [UInt8('I')])))
            read_segment(sock)
            send(sock, bound)
            # An unsuccessful Close leaves the first statement in the cache.
            read_segment(sock)
            send(sock, vcat(error_response("ERROR", "57014", "cancelled"), pgmsg('Z', [UInt8('I')])))
            read_segment(sock)
            send(sock, bound)
            # Close and prepare in one trip, including when Parse fails.
            read_segment(sock)
            send(sock, vcat(pgmsg('3', UInt8[]), no_data_replies("DO")))
            read_segment(sock)
            send(sock, vcat(pgmsg('3', UInt8[]), error_response("ERROR", "42601", "syntax error"),
                            pgmsg('Z', [UInt8('I')])))
            drain(sock)
        end)) do port, accepted
            conn = execute_connection(port)
            Postgres.set_statement_cache_maxsize!(conn, 2)
            run(sql) = Postgres.command_tag(DBInterface.execute(conn, sql; prepare=true))
            @test run("DO 1") == "DO"
            @test run("DO 1") == "DO"
            err = connect_err(() -> run("DO 2"))
            @test err isa Postgres.API.Error
            @test err.code == "22P02"
            @test isopen(conn)
            @test run("DO 2") == "DO"
            @test_throws Postgres.API.Error run("DO 3")
            @test run("DO 1") == "DO"
            @test run("DO 3") == "DO"
            @test_throws Postgres.API.Error run("DO 4")
            @test only(keys(Postgres.get_cached_statements(conn))) == "DO 3"
            close(conn)
        end
        fresh, hit, replace = collect("PDBES"), collect("BES"), collect("CPDBES")
        @test segments == [fresh, hit, fresh, hit, replace, hit, replace, replace]
        first_name, second_name = statements[1], statements[4]
        @test statements[1:6] == [first_name, first_name, first_name, second_name, second_name, second_name]
        @test statements[9] == first_name
        @test closed == [first_name, second_name, first_name]
        @test !isempty(first_name) && !isempty(second_name) && first_name != second_name
    end

    @testset "result rows outlive the bytes of later rows" begin
        cols = [("t", 25), ("n", 23), ("j", 114), ("a", 1009), ("b", 17), ("u", 2950), ("ts", 1114)]
        row(i) = (repeat("α", 61 - i) * string(i), string(i), "{\"k\":\"" * repeat("β", i) * "\"}",
                  "{" * repeat("γ", 61 - i) * "," * string(i) * "}", "\\x" * repeat("ff", 61 - i),
                  string(UUID(UInt128(i))), "2020-01-01 00:00:0$(i % 10).$(i)")
        # messages shrink, grow past every earlier one, then shrink again
        order = vcat(1:60, 60:-1:1, 1:2:60)
        bad_row3 = [row(1), row(2), (row(3)[1], "x", row(3)[3:end]...), row(4)]
        with_fake_server(serve_idle(sock -> begin
            read_unnamed_segment(sock)
            send(sock, rows_replies(cols, [row(i) for i in order]))
            read_unnamed_segment(sock)
            send(sock, rows_replies(cols, bad_row3))
            read_unnamed_segment(sock)
            send(sock, rows_replies(cols, [row(5)]))
            read_unnamed_segment(sock)
            replies = rows_replies(cols, [row(1), row(2)]; complete=false)
            send(sock, replies[1:end-20])
            close(sock)
        end)) do port, accepted
            conn = execute_connection(port)
            res = DBInterface.execute(conn, "SELECT")
            @test length(res) == length(order)
            for (r, i) in zip(res, order)
                expected = row(i)
                @test r.t == expected[1]
                @test r.n == i
                @test JSON.parse(r.j)["k"] == repeat("β", i)
                @test r.a == [repeat("γ", 61 - i), string(i)]
                @test r.b == fill(0xff, 61 - i)
                @test r.u == UUID(UInt128(i))
                @test r.ts == Postgres.API.pg_parse_timestamp(expected[7])
            end
            # a value that fails to decode leaves the connection usable
            @test_throws ArgumentError DBInterface.execute(conn, "SELECT")
            @test isopen(conn)
            @test only(DBInterface.execute(conn, "SELECT")).t == row(5)[1]
            # a row cut short by the connection closing
            @test_throws EOFError DBInterface.execute(conn, "SELECT")
            @test !isopen(conn)
        end
    end

    @testset "a protocol error in a result closes the connection" begin
        cases = (
            ("an unknown message type", pgmsg('W', UInt8[1, 2, 3]), "unexpected message type 'W'"),
            ("a malformed ReadyForQuery", pgmsg('Z', UInt8['I', 0x00]), "invalid ReadyForQuery"),
        )
        for (label, bad, text) in cases, T in (Any, Vector{@NamedTuple{n::Int}})
            @testset "$label, result type $T" begin
                with_fake_server(serve_idle(sock -> begin
                    read_unnamed_segment(sock)
                    send(sock, vcat(rows_replies([("n", 23)], [("1",)]; complete=false), bad))
                    drain(sock)
                end)) do port, accepted
                    conn = execute_connection(port)
                    err = connect_err(() -> DBInterface.execute(conn, "SELECT", nothing, T))
                    @test err isa Postgres.API.Error
                    @test occursin(text, errtext(err))
                    # the stream position is unknown: the socket must not be reused
                    @test !isopen(conn)
                end
            end
        end
    end
end

# A NOTIFY that arrives while the connection is idle is read by whatever the
# connection does next, often before the first reply to Parse, Describe, Bind,
# or Close. A notice can come before any of them too.
@testset "notices and notifications are dispatched in every wait" begin
    notice_and_notify(tag) = vcat(notice_msg("NOTICE", "00000", tag), notification_msg(77, "chan", tag))
    no_cache_connection(port, style) = Postgres.Connection(host="127.0.0.1", port=port, user="u", dbname="db",
        sslmode="disable", gssencmode="disable", statement_cache_maxsize=0, style=style)
    function serve_statements(sock)
        read_unnamed_segment(sock)
        send(sock, vcat(notice_and_notify("before ParseComplete"), pgmsg('1', UInt8[]),
                        notice_and_notify("before ParameterDescription"), pgmsg('t', UInt8[0x00, 0x00]),
                        notice_and_notify("before NoData"), pgmsg('n', UInt8[]),
                        notice_and_notify("before BindComplete"), pgmsg('2', UInt8[]),
                        pgmsg('C', Vector{UInt8}("DO\0")), pgmsg('Z', [UInt8('I')])))
        [first(read_message(sock)) for _ in 1:3] == ['P', 'D', 'S'] || error("fake server: expected Parse/Describe/Sync")
        send(sock, vcat(notice_and_notify("before prepare ParseComplete"), pgmsg('1', UInt8[]),
                        pgmsg('t', UInt8[0x00, 0x00]), pgmsg('n', UInt8[]),
                        notice_and_notify("before prepare ReadyForQuery"), pgmsg('Z', [UInt8('I')])))
        [first(read_message(sock)) for _ in 1:3] == ['B', 'E', 'S'] || error("fake server: expected Bind/Execute/Sync")
        send(sock, vcat(notice_and_notify("before statement BindComplete"), pgmsg('2', UInt8[]),
                        pgmsg('C', Vector{UInt8}("DO\0")), pgmsg('Z', [UInt8('I')])))
        [first(read_message(sock)) for _ in 1:2] == ['C', 'S'] || error("fake server: expected Close/Sync")
        send(sock, vcat(notice_and_notify("before CloseComplete"), pgmsg('3', UInt8[]), pgmsg('Z', [UInt8('I')])))
        drain(sock)
    end
    style = RecordingStyle()
    with_fake_server(serve_idle(serve_statements)) do port, accepted
        conn = no_cache_connection(port, style)
        @test Postgres.command_tag(DBInterface.execute(conn, "DO \$\$ BEGIN END \$\$")) == "DO"
        stmt = DBInterface.prepare(conn, "DO \$\$ BEGIN END \$\$")
        @test Postgres.command_tag(DBInterface.execute(stmt)) == "DO"
        DBInterface.close!(stmt)
        @test isopen(conn)
        close(conn)
    end
    tags = ["before ParseComplete", "before ParameterDescription", "before NoData", "before BindComplete",
            "before prepare ParseComplete", "before prepare ReadyForQuery", "before statement BindComplete",
            "before CloseComplete"]
    @test [n.payload for n in style.notifications] == tags
    @test [n["M"] for n in style.notices] == tags

    @testset "during startup" begin
        style = RecordingStyle()
        with_fake_server((sock, n) -> begin
            read_startup(sock)
            send(sock, vcat(auth_msg(0), notice_and_notify("during startup"), ready_bundle()))
            drain(sock)
        end) do port, accepted
            conn = fake_connection(port, style)
            @test isopen(conn)
            close(conn)
        end
        @test [n.payload for n in style.notifications] == ["during startup"]
        @test [n["M"] for n in style.notices] == ["during startup"]
    end
end
end
