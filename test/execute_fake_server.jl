# Unnamed execute against a scripted server: the connection failing before the
# replies to Parse/Describe/Bind arrive. A live server does not flush those
# replies until Execute finishes, so a connection lost during a long statement
# fails here. Reuses the fake-server helpers from gssapi.jl and
# isvalid_fake_server.jl.

# read the client's Parse/Describe/Bind/Execute/Sync segment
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

function test_execute_fake_server()
@testset "unnamed execute against a scripted server" begin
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
                ex = Postgres.API.exec_unnamed(conn.style, conn.socket, "SELECT", Union{String, Missing}[],
                                               conn.type_registry, false, 0, conn.server_parameters)
                seen = Int[]
                try
                    StructUtils.applyeach(conn.style, ex) do i, row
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
    partial_replies = (
        "before ParseComplete" => UInt8[],
        "before ParameterDescription" => pgmsg('1', UInt8[]),
        "before BindComplete" => vcat(pgmsg('1', UInt8[]), pgmsg('t', UInt8[0x00, 0x00]), pgmsg('n', UInt8[])),
    )
    for (label, sent) in partial_replies
        @testset "connection lost $label" begin
            with_fake_server(serve_idle(sock -> begin
                read_unnamed_segment(sock)
                isempty(sent) || send(sock, sent)
                close(sock)
            end)) do port, accepted
                conn = execute_connection(port)
                err = connect_err(() -> DBInterface.execute(conn, "SELECT pg_sleep(\$1)", [60]))
                @test err isa EOFError
                # the stream position is unknown: the socket must not be reused
                @test !isopen(conn)
                err = connect_err(() -> DBInterface.execute(conn, "SELECT 1"))
                @test err isa Postgres.PostgresInterfaceError
                @test occursin("closed or disconnected", errtext(err))
            end
        end
    end

    @testset "connection lost before ParseComplete reconnects on next use" begin
        handler = function (sock, n)
            serve_idle(sock -> begin
                read_unnamed_segment(sock)
                if n == 1
                    close(sock)
                else
                    send(sock, no_data_replies("DO"))
                    drain(sock)
                end
            end)(sock, n)
        end
        with_fake_server(handler) do port, accepted
            conn = execute_connection(port; reconnect=true)
            @test connect_err(() -> DBInterface.execute(conn, "DO \$\$ BEGIN PERFORM pg_sleep(60); END \$\$")) isa EOFError
            @test !isopen(conn)
            result = @test_logs (:warn, r"reconnected") DBInterface.execute(conn, "DO \$\$ BEGIN END \$\$")
            @test Postgres.command_tag(result) == "DO"
            @test accepted[] == 2
            @test isopen(conn)
            close(conn)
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
        [first(read_message(sock)) for _ in 1:2] == ['P', 'S'] || error("fake server: expected Parse/Sync")
        send(sock, vcat(notice_and_notify("before prepare ParseComplete"), pgmsg('1', UInt8[]), pgmsg('Z', [UInt8('I')])))
        [first(read_message(sock)) for _ in 1:2] == ['D', 'S'] || error("fake server: expected Describe/Sync")
        send(sock, vcat(pgmsg('t', UInt8[0x00, 0x00]), pgmsg('n', UInt8[]),
                        notice_and_notify("before describe ReadyForQuery"), pgmsg('Z', [UInt8('I')])))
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
            "before prepare ParseComplete", "before describe ReadyForQuery", "before statement BindComplete",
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
