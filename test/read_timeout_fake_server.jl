# read_timeout against scripted servers that go silent, answer slowly, or say
# nothing because nothing is due. Reuses the fake-server helpers from
# gssapi.jl, isvalid_fake_server.jl, execute_fake_server.jl and
# notification_deadlines.jl.

read_timeout_connection(port; kw...) = Postgres.Connection(; host="127.0.0.1", port=port, user="u", dbname="db",
                                                           sslmode="disable", gssencmode="disable", read_timeout=1, kw...)

function expect_read_timeout(f, conn)
    started = time()
    err = connect_err(f)
    @test err isa Postgres.Error
    err isa Postgres.Error || return
    @test err.severity == "FATAL"
    @test err.code == "08006"
    @test occursin("timeout expired", err.message)
    @test 0.9 < time() - started < 5
    # a late reply must never answer the next statement
    @test !isopen(conn)
    @test connect_err(() -> DBInterface.execute(conn, "DO 1")) isa Postgres.PostgresInterfaceError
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

    value = "v"^50_000 # large enough to be read straight into its own buffer
    replies = rows_replies([("a", 25)], [(value,), (value,)])

    @testset "a reply that stops part way" begin
        # inside the first message, inside a large value, between two rows
        for sent in (3, 30_000, 50_100)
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
            started = time()
            err = @test_logs (:warn, r"reconnected") connect_err(() -> DBInterface.execute(conn, "DO 1"))
            @test err isa Postgres.Error && err.code == "08006"
            @test time() - started < 5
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
