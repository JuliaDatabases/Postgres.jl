# read_timeout against scripted servers that go silent, answer slowly, or say
# nothing because nothing is due.

read_timeout_connection(port; kw...) = fake_connection(port, Postgres.PostgresStyle(); read_timeout=1, kw...)

function expect_messages(sock, codes)
    for code in codes
        first(read_message(sock)) == code || error("expected $code")
    end
end

function expect_read_timeout(f, conn)
    # Bound the test even if a read stops honoring its deadline.
    watchdog = Timer(_ -> Postgres.API.abort(conn.socket), 10)
    started = time_ns()
    err = try
        connect_err(f)
    finally
        close(watchdog)
    end
    elapsed = (time_ns() - started) / 1e9
    @test err isa Postgres.Error
    err isa Postgres.Error || return
    @test err.severity == "FATAL"
    @test err.code == "08006"
    @test occursin("timeout expired", err.message)
    @test 0.9 < elapsed < 10
    # a late reply must never answer the next statement
    @test !isopen(conn)
    @test !Postgres.isvalid(conn)
    if !conn.reconnect
        @test_throws Postgres.PostgresInterfaceError DBInterface.execute(conn, "DO 1")
    end
    return
end

# sends `bytes` in `count` pieces, `pause` seconds apart
function send_slowly(sock, bytes, count, pause)
    for piece in Iterators.partition(bytes, cld(length(bytes), count))
        send(sock, collect(piece))
        sleep(pause)
    end
    return
end

function test_read_timeout_fake_server()
@testset "read_timeout" begin
    @testset "a server that never answers" begin
        with_fake_server(serve_idle(sock -> (read_unnamed_segment(sock); drain(sock)))) do port, accepted
            conn = read_timeout_connection(port)
            expect_read_timeout(() -> DBInterface.execute(conn, "DO 1"), conn)
        end
    end

    @testset "lost COPY acknowledgement inside a transaction" begin
        sql = "COPY t FROM STDIN"
        with_fake_server(serve_idle(sock -> begin
            read_query(sock, "BEGIN")
            send(sock, vcat(tag_msg("BEGIN"), ready_msg('T')))
            read_query(sock, sql)
            send(sock, copy_response('G'))
            expect_messages(sock, "dc")
            eof(sock) || error("unexpected command after COPY timeout")
        end)) do port, accepted
            conn = read_timeout_connection(port; reconnect=true)
            expect_read_timeout(conn) do
                Postgres.transaction(conn) do tx
                    Postgres.copy_from(tx, sql, "1\n")
                end
            end
            @test !Postgres.in_transaction(conn)
            @test accepted[] == 1
            close(conn)
        end
    end

    @testset "cursor timeout during $operation" for operation in (:fetch, :close)
        handler = function (sock, n)
            serve_idle(sock -> begin
                if n == 1
                    read_query(sock, "BEGIN")
                    send(sock, vcat(tag_msg("BEGIN"), ready_msg('T')))
                    expect_messages(sock, "PDS")
                    send(sock, vcat(pgmsg('1', UInt8[]), pgmsg('t', be16(0)),
                                    row_description([("a", 23)]), ready_msg('T')))
                    expect_messages(sock, "BES")
                    send(sock, vcat(pgmsg('2', UInt8[]), data_row(("1",)), pgmsg('s', UInt8[]), ready_msg('T')))
                    expect_messages(sock, operation == :fetch ? "ES" : "CS")
                    eof(sock) || error("unexpected command after cursor timeout")
                else
                    serve_statement(sock)
                    serve_statement(sock)
                    drain(sock)
                end
            end)(sock, n)
        end
        with_fake_server(handler) do port, accepted
            conn = read_timeout_connection(port; reconnect=true)
            cur = Postgres.cursor(conn, "SELECT a FROM t"; fetchsize=1)
            @test first(cur).a == 1
            expect_read_timeout(() -> operation == :fetch ? iterate(cur) : close(cur), conn)
            @test !Postgres.in_transaction(conn)
            @test accepted[] == 1
            @test_logs (:warn, r"reconnected") DBInterface.execute(conn, "DO 1")
            # The old cursor must not send Close or Execute on the new session.
            close(cur)
            @test iterate(cur) === nothing
            @test Postgres.command_tag(DBInterface.execute(conn, "DO 2")) == "DO"
            @test accepted[] == 2
            close(conn)
        end
    end

    value = "v"^50_000 # large enough to be read straight into its own buffer
    replies = rows_replies([("a", 25)], [(value,), (value,)])

    @testset "a reply that stops part way" begin
        # inside the first message, inside a large value, between two rows
        first_row_end = length(rows_replies([("a", 25)], [(value,)]; complete=false))
        for sent in (3, 30_000, first_row_end)
            with_fake_server(serve_idle(sock -> begin
                read_unnamed_segment(sock)
                send(sock, replies[1:sent])
                drain(sock)
            end)) do port, accepted
                conn = read_timeout_connection(port)
                expect_read_timeout(() -> Tables.rowtable(DBInterface.execute(conn, "SELECT a FROM t")), conn)
            end
        end
    end

    @testset "a slow reply is not cut off while it keeps arriving" begin
        with_fake_server(serve_idle(sock -> begin
            read_unnamed_segment(sock)
            send_slowly(sock, replies, 6, 0.4)
            drain(sock)
        end)) do port, accepted
            conn = read_timeout_connection(port)
            started = time()
            rows = Tables.rowtable(DBInterface.execute(conn, "SELECT a FROM t"))
            @test time() - started > 1.5
            @test [row.a for row in rows] == [value, value]
            close(conn)
        end
    end

    @testset "an idle connection stays usable" begin
        with_fake_server(serve_idle(sock -> (serve_statement(sock); serve_statement(sock); drain(sock)))) do port, accepted
            conn = read_timeout_connection(port)
            @test Postgres.command_tag(DBInterface.execute(conn, "DO 1")) == "DO"
            sleep(1.5)
            @test Postgres.isvalid(conn)
            @test Postgres.command_tag(DBInterface.execute(conn, "DO 1")) == "DO"
            close(conn)
        end
    end

    @testset "eof preserves pending input and bounds its own wait" begin
        with_notification_peer(; read_timeout=1) do conn, peer
            send(peer, notification_msg(1, "jobs", "ready"))
            @test !eof(conn.socket)
            @test Postgres.wait_for_notification(conn; timeout=5).payload == "ready"
            expect_read_timeout(() -> eof(conn.socket), conn)
        end
    end

    @testset "waiting for a notification is not a wait for a reply" begin
        with_fake_server(serve_idle(sock -> begin
            serve_statement(sock)
            sleep(1.5)
            send(sock, notification_msg(1, "jobs", "ready"))
            drain(sock)
        end)) do port, accepted
            conn = read_timeout_connection(port)
            DBInterface.execute(conn, "DO 1")
            @test Postgres.wait_for_notification(conn; timeout=5).payload == "ready"
            @test isopen(conn)
            close(conn)
        end
    end

    @testset "a reconnect keeps the limit" begin
        handler = function (sock, n)
            serve_idle(sock -> begin
                read_unnamed_segment(sock)
                n == 1 ? close(sock) : drain(sock)
            end)(sock, n)
        end
        with_fake_server(handler) do port, accepted
            conn = read_timeout_connection(port; reconnect=true)
            @test connect_err(() -> DBInterface.execute(conn, "DO 1")) isa EOFError
            @test_logs (:warn, r"reconnected") expect_read_timeout(() -> DBInterface.execute(conn, "DO 1"), conn)
            @test accepted[] == 2
            close(conn)
        end
    end

    @testset "TLS" begin
        if Sys.which("openssl") === nothing
            @test_skip false
        else
            mktempdir() do dir
                generate_ssl_material(dir)
                tls = Postgres.Reseau.TLS
                for version in (tls.TLS1_2_VERSION, tls.TLS1_3_VERSION)
                    config = tls.Config(verify_peer=false, cert_file=joinpath(dir, "server.crt"),
                        key_file=joinpath(dir, "server.key"), min_version=version, max_version=version)
                    with_notification_tls_peer(config; read_timeout=1) do conn, peer
                        expect_read_timeout(() -> DBInterface.execute(conn, "DO 1"), conn)
                    end
                end
            end
        end
    end

    @testset "no limit when unset, zero or negative" begin
        @test all(iszero ∘ Postgres.API.timeout_ns, (nothing, 0, -1))
        @test Postgres.API.timeout_ns(40) == 40_000_000_000
        @test Postgres.API.timeout_ns(typemax(Int)) > 0 # clamped, not overflowed
        with_fake_server(serve_idle(sock -> begin
            read_unnamed_segment(sock)
            sleep(1.5)
            send(sock, no_data_replies("DO"))
            drain(sock)
        end)) do port, accepted
            conn = read_timeout_connection(port; read_timeout=0)
            @test Postgres.command_tag(DBInterface.execute(conn, "DO 1")) == "DO"
            close(conn)
        end
    end
end
end

# called from test_gssapi, while the scripted Kerberos library is in place
function test_gss_read_timeout()
@testset "read_timeout under GSS encryption" begin
    with_notification_peer(gss=true, read_timeout=1) do conn, peer
        expect_read_timeout(() -> DBInterface.execute(conn, "DO 1"), conn)
    end
end
end
