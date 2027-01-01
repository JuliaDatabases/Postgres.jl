# start_transaction(conn; defer_begin=true): BEGIN travels with the first
# statement. No statement may run outside the transaction, and nothing that may
# have reached the server is sent again. The scripted server sees what is sent
# and when; the real one shows, from a second connection, what was kept.

const DEFERRED_STATES = (none=Postgres.API.BEGIN_NONE, pending=Postgres.API.BEGIN_PENDING,
                         in_flight=Postgres.API.BEGIN_IN_FLIGHT, failed=Postgres.API.BEGIN_FAILED)
begin_state(conn) = conn.deferred_begin.state

# a message's type, with the SQL text of Parse and Query
function wire_event(sock)
    code, body = read_message(sock)
    code == 'Q' && return "Q:" * String(body[1:end-1])
    code == 'P' || return string(code)
    return "P:" * String(split(String(body), '\0')[2])
end
# everything through the next Sync, simple query or Terminate
function read_segment(sock)
    events = String[]
    while isempty(events) || !(last(events) in ("S", "X") || startswith(last(events), "Q:"))
        push!(events, wire_event(sock))
    end
    return events
end

const BEGIN_REPLY = vcat(pgmsg('1', UInt8[]), pgmsg('2', UInt8[]), pgmsg('C', vcat(codeunits("BEGIN"), 0x00)))
in_transaction_reply(tag) = (reply = no_data_replies(tag); reply[end] = UInt8('T'); reply)
deferred_segment(sql, mode="") = ["P:BEGIN" * mode, "B", "E", "P:" * sql, "D", "B", "E", "S"]

function lock_is_free(conn)
    return fetch(Threads.@spawn trylock(conn.lock) && (unlock(conn.lock); true))
end

# Records every later message, so a test can assert that nothing more was sent.
function record_rest!(events, sock)
    try
        while true
            push!(events, wire_event(sock))
        end
    catch
    end
end

# Records the transaction status a notice callback sees.
struct StatusNoticeStyle <: Postgres.AbstractPostgresStyle
    seen::Vector{Symbol}
end
const STATUS_CONNECTION = Ref{Any}()
Postgres.notice_callback(style::StatusNoticeStyle, notice) =
    push!(style.seen, Postgres.transaction_status(STATUS_CONNECTION[]))

function test_deferred_begin_fake_server()
@testset "deferred BEGIN against a scripted server" begin
    @testset "one segment with one Sync" begin
        seen = Vector{String}[]
        with_fake_server(serve_idle(sock -> begin
            push!(seen, read_segment(sock))
            send(sock, vcat(BEGIN_REPLY, in_transaction_reply("INSERT 0 1")))
            push!(seen, read_segment(sock))
            send(sock, vcat(tag_msg("COMMIT"), ready_msg('I')))
            # an empty block sends nothing: the next message is this statement
            push!(seen, read_segment(sock))
            send(sock, no_data_replies("DO"))
        end)) do port, accepted
            conn = execute_connection(port)
            Postgres.transaction(conn; defer_begin=true, mode="READ WRITE") do tx
                @test begin_state(tx) == DEFERRED_STATES.pending
                @test Postgres.in_transaction(tx)
                DBInterface.execute(tx, "INSERT")
                @test begin_state(tx) == DEFERRED_STATES.none
                @test tx.server_in_transaction
            end
            @test DBInterface.transaction(() -> 7, conn; defer_begin=true) == 7
            Postgres.start_transaction(conn; defer_begin=true)
            Postgres.rollback(conn)
            @test !Postgres.in_transaction(conn)
            DBInterface.execute(conn, "DO")
            @test seen == [deferred_segment("INSERT", " READ WRITE"), ["Q:COMMIT"], ["P:DO", "D", "B", "E", "S"]]
            close(conn)
        end
    end

    @testset "the default still sends BEGIN alone" begin
        seen = Vector{String}[]
        with_fake_server(serve_idle(sock -> begin
            push!(seen, read_segment(sock))
            send(sock, vcat(tag_msg("BEGIN"), ready_msg('T')))
            push!(seen, read_segment(sock))
            send(sock, in_transaction_reply("INSERT 0 1"))
            push!(seen, read_segment(sock))
            send(sock, vcat(tag_msg("COMMIT"), ready_msg('I')))
        end)) do port, accepted
            conn = execute_connection(port)
            Postgres.transaction(tx -> DBInterface.execute(tx, "INSERT"), conn)
            @test seen == [["Q:BEGIN"], ["P:INSERT", "D", "B", "E", "S"], ["Q:COMMIT"]]
            close(conn)
        end
    end

    @testset "connection lost: $name" for (name, reply) in (
            "before BEGIN's reply" => UInt8[],
            "inside BEGIN's reply" => BEGIN_REPLY[1:7],
            "after BEGIN's reply" => BEGIN_REPLY,
            "after the statement, before ReadyForQuery" => vcat(BEGIN_REPLY, in_transaction_reply("INSERT 0 1")[1:end-6]))
        later = String[]
        connections = Ref(0)
        with_fake_server((sock, n) -> begin
            connections[] = n
            serve_idle(sock -> begin
                n == 1 || return record_rest!(later, sock)
                read_segment(sock)
                send(sock, reply)
            end)(sock, n)
        end) do port, accepted
            conn = execute_connection(port; reconnect=true)
            Postgres.start_transaction(conn; defer_begin=true)
            @test connect_err(() -> DBInterface.execute(conn, "INSERT")) !== nothing
            @test !isopen(conn)
            # the block goes on: nothing may reconnect or be sent again
            for use in (() -> DBInterface.execute(conn, "INSERT"), () -> Postgres.execute_script(conn, "INSERT"),
                        () -> Postgres.start_transaction(conn), () -> Postgres.commit(conn))
                @test connect_err(use) isa Postgres.PostgresInterfaceError
            end
            @test connections[] == 1
            @test isempty(later)
            @test !Postgres.in_transaction(conn)
            @test begin_state(conn) == DEFERRED_STATES.none
        end
    end

    @testset "connection lost before the send" begin
        with_fake_server(serve_idle(close)) do port, accepted
            conn = execute_connection(port; reconnect=true)
            Postgres.start_transaction(conn; defer_begin=true)
            @test connect_err(() -> DBInterface.execute(conn, "INSERT")) !== nothing
            @test connect_err(() -> DBInterface.execute(conn, "INSERT")) isa Postgres.PostgresInterfaceError
            @test accepted[] == 1
            @test connect_err(() -> Postgres.rollback(conn)) isa Postgres.PostgresInterfaceError
            @test !Postgres.in_transaction(conn)
        end
    end

    @testset "a reply that is not BEGIN's ends the session" begin
        for reply in (vcat(pgmsg('1', UInt8[]), pgmsg('2', UInt8[]), tag_msg("ROLLBACK")),
                      vcat(pgmsg('1', UInt8[]), pgmsg('2', UInt8[]), pgmsg('C', UInt8[0x49])),
                      # BEGIN refused, yet the server says a transaction is open
                      vcat(error_response("ERROR", "XX000", "odd"), ready_msg('T')))
            with_fake_server(serve_idle(sock -> (read_segment(sock); send(sock, reply); drain(sock)))) do port, accepted
                conn = execute_connection(port)
                Postgres.start_transaction(conn; defer_begin=true)
                @test connect_err(() -> DBInterface.execute(conn, "INSERT")) !== nothing
                @test !isopen(conn)
            end
        end
    end

    # The server never answers from some point on. Interrupt the waiting task.
    @testset "interrupt: $name, $how" for (name, reply) in (
            "before BEGIN's reply" => UInt8[],
            "after ParseComplete" => pgmsg('1', UInt8[]),
            "inside CommandComplete" => BEGIN_REPLY[1:end-3],
            "after BEGIN's tag" => BEGIN_REPLY,
            "before ReadyForQuery" => vcat(BEGIN_REPLY, in_transaction_reply("INSERT 0 1")[1:end-6])),
            (how, use) in ("carried" => conn -> DBInterface.execute(conn, "INSERT"),
                           "prepared" => conn -> DBInterface.execute(conn, "INSERT"; prepare=true),
                           "batch" => conn -> (b = Postgres.Batch(conn); fetch(Postgres.queue!(b, "INSERT"))),
                           "alone" => conn -> Postgres.execute_script(conn, "INSERT"))
        # sent alone, BEGIN is followed by ReadyForQuery and not by a statement
        how == "alone" && length(reply) > length(BEGIN_REPLY) && continue
        later = String[]
        reached = Channel{Nothing}(1)
        with_fake_server(serve_idle(sock -> begin
            read_segment(sock)
            send(sock, reply)
            put!(reached, nothing)
            record_rest!(later, sock)
        end)) do port, accepted
            conn = execute_connection(port)
            Postgres.start_transaction(conn; defer_begin=true)
            task = @async connect_err(() -> use(conn))
            take!(reached)
            sleep(0.05)
            length(reply) < length(BEGIN_REPLY) && @test begin_state(conn) == DEFERRED_STATES.in_flight
            # a second task is waiting for the lock meanwhile
            second = @async connect_err(() -> DBInterface.execute(conn, "INSERT 2"))
            sleep(0.01)
            schedule(task, InterruptException(); error=true)
            @test timedwait(() -> istaskdone(task) && istaskdone(second), 10.0) == :ok
            @test fetch(task) isa InterruptException
            @test fetch(second) isa Postgres.PostgresInterfaceError
            @test lock_is_free(conn)
            @test !isopen(conn)
            @test connect_err(() -> Postgres.rollback(conn)) isa Postgres.PostgresInterfaceError
            @test !Postgres.in_transaction(conn)
            @test all(==("X"), later)
        end
    end

    # An interrupt can land between marking BEGIN as sent and writing it. The
    # connection is then open, and nobody knows whether the server has a BEGIN.
    @testset "in flight on entry: $name" for (name, use) in (
            "execute" => conn -> DBInterface.execute(conn, "INSERT"),
            "execute prepared" => conn -> DBInterface.execute(conn, "INSERT"; prepare=true),
            "prepare" => conn -> DBInterface.prepare(conn, "INSERT"),
            "batch" => conn -> (b = Postgres.Batch(conn); Postgres.queue!(b, "INSERT"); Postgres.run!(b)),
            "cursor" => conn -> Postgres.cursor(conn, "INSERT"),
            "execute_script" => conn -> Postgres.execute_script(conn, "INSERT"),
            "copy_from" => conn -> Postgres.copy_from(conn, "COPY t FROM STDIN", "1\n"),
            "copy_to" => conn -> Postgres.copy_to(conn, "COPY t TO STDOUT"),
            "start_transaction" => conn -> Postgres.start_transaction(conn),
            "commit" => conn -> Postgres.commit(conn),
            "rollback" => conn -> Postgres.rollback(conn),
            "set_statement_timeout!" => conn -> Postgres.set_statement_timeout!(conn, 5),
            "wait_for_notification" => conn -> Postgres.wait_for_notification(conn; timeout=0.1),
            "clear_statement_cache!" => conn -> Postgres.clear_statement_cache!(conn),
            "set_statement_cache_maxsize!" => conn -> Postgres.set_statement_cache_maxsize!(conn, 0))
        later = String[]
        with_fake_server(serve_idle(sock -> record_rest!(later, sock))) do port, accepted
            # the timeout only bounds a driver that sends something and waits
            conn = fake_connection(port, Postgres.PostgresStyle(); reconnect=true, read_timeout=1)
            Postgres.start_transaction(conn; defer_begin=true)
            conn.deferred_begin.state = DEFERRED_STATES.in_flight
            @test connect_err(() -> use(conn)) isa Postgres.PostgresInterfaceError
            @test !isopen(conn)
            @test lock_is_free(conn)
            @test accepted[] == 1
        end
        @test isempty(later)
    end
    @testset "in flight when validated or released" begin
        with_fake_server(serve_idle(drain)) do port, accepted
            conn = execute_connection(port)
            Postgres.start_transaction(conn; defer_begin=true)
            conn.deferred_begin.state = DEFERRED_STATES.in_flight
            @test !Postgres.isvalid(conn)
            @test !isopen(conn)
            pool = Postgres.ConnectionPool(() -> execute_connection(port); limit=1)
            conn = Postgres.acquire(pool)
            Postgres.start_transaction(conn; defer_begin=true)
            conn.deferred_begin.state = DEFERRED_STATES.in_flight
            Postgres.release(pool, conn)
            other = Postgres.acquire(pool)
            @test other !== conn
            @test !isopen(conn)
            Postgres.release(pool, other)
            close(pool)
        end
    end
    # A callback that runs while BEGIN's reply is read must not add a statement.
    @testset "a callback inside BEGIN's reply" begin
        later = String[]
        with_fake_server(serve_idle(sock -> begin
            read_segment(sock)
            send(sock, vcat(pgmsg('1', UInt8[]), notice_msg("NOTICE", "00000", "hi")))
            record_rest!(later, sock)
        end)) do port, accepted
            conn = fake_connection(port, ReentrantNoticeStyle(); read_timeout=2)
            REENTRANT_CONNECTION[] = conn
            Postgres.start_transaction(conn; defer_begin=true)
            @test connect_err(() -> DBInterface.execute(conn, "INSERT")) isa Postgres.PostgresInterfaceError
            @test !isopen(conn)
        end
        @test isempty(later)
    end
    @testset "transaction_status in a notice callback" begin
        seen = Symbol[]
        with_fake_server(serve_idle(sock -> begin
            read_segment(sock)
            notice = notice_msg("NOTICE", "00000", "hi")
            # one notice from BEGIN, one from its statement
            send(sock, vcat(pgmsg('1', UInt8[]), notice, BEGIN_REPLY[6:end],
                            notice, in_transaction_reply("INSERT 0 1")))
            for _ in 1:2 # a later statement, then a batch
                read_segment(sock)
                send(sock, vcat(notice, in_transaction_reply("INSERT 0 1")))
            end
            drain(sock)
        end)) do port, accepted
            conn = fake_connection(port, StatusNoticeStyle(seen); read_timeout=5)
            STATUS_CONNECTION[] = conn
            @test Postgres.transaction_status(conn) === :idle
            Postgres.start_transaction(conn; defer_begin=true)
            @test Postgres.transaction_status(conn) === :deferred
            DBInterface.execute(conn, "INSERT")
            @test seen == [:unknown, :unknown]
            @test isopen(conn)
            @test Postgres.transaction_status(conn) === :active
            DBInterface.execute(conn, "INSERT")
            @test seen == [:unknown, :unknown, :active]
            batch = Postgres.Batch(conn)
            Postgres.queue!(batch, "INSERT")
            Postgres.run!(batch)
            @test seen == [:unknown, :unknown, :active, :unknown]
            @test isopen(conn)
            @test Postgres.transaction_status(conn) === :active
            close(conn)
            @test Postgres.transaction_status(conn) === :unknown
        end
    end
end
end

# A parameter whose conversion to text calls `use`, and swallows its error.
struct ReentrantParameter
    use::Function
end
Base.string(parameter::ReentrantParameter) = (connect_err(parameter.use); "1")

# A logger that calls `use` once, for the n-th message the driver sends.
mutable struct ReentrantLogger <: Base.CoreLogging.AbstractLogger
    const use::Function
    remaining::Int
end
Base.CoreLogging.min_enabled_level(::ReentrantLogger) = Base.CoreLogging.Info
Base.CoreLogging.shouldlog(::ReentrantLogger, args...) = true
Base.CoreLogging.catch_exceptions(::ReentrantLogger) = false
function Base.CoreLogging.handle_message(logger::ReentrantLogger, level, message, args...; kw...)
    startswith(string(message), "sending") || return
    (logger.remaining -= 1) == 0 && logger.use()
    return
end

struct ReentrantNoticeStyle <: Postgres.API.AbstractPostgresStyle end
const REENTRANT_CONNECTION = Ref{Any}(nothing)
const PREPARED_STATEMENT = Ref{Any}(nothing)
Postgres.API.notice_callback(::ReentrantNoticeStyle, notice) =
    (DBInterface.execute(REENTRANT_CONNECTION[], "INSERT 2"); nothing)

function test_deferred_begin(cfg)
    # Other sessions see a commit at once; not waiting for the disk keeps the
    # many small transactions here fast.
    connect(; kw...) = DBInterface.connect(Postgres.Connection, cfg.host, cfg.user, cfg.password;
                                           dbname=cfg.dbname, port=cfg.port,
                                           options="-c synchronous_commit=off", kw...)
    scalar(conn, sql) = first(only(DBInterface.execute(conn, sql)))
    outcome(f) = (err = connect_err(f); err isa Postgres.Error ? err.code : err === nothing ? "" : string(typeof(err)))
    witness = connect()
    DBInterface.execute(witness, "CREATE TABLE deferred_begin (id int)")
    rows() = [row.id for row in DBInterface.execute(witness, "SELECT id FROM deferred_begin ORDER BY id")]
    delete_rows() = DBInterface.execute(witness, "DELETE FROM deferred_begin")
    insert(conn, id) = DBInterface.execute(conn, raw"INSERT INTO deferred_begin VALUES ($1)", (id,))
    # A later write on the same connection must be kept, and seen by others.
    function still_usable(conn)
        delete_rows()
        insert(conn, 99)
        @test rows() == [99]
        Postgres.transaction(tx -> insert(tx, 100), conn; defer_begin=true)
        @test rows() == [99, 100]
        delete_rows()
    end
@testset "deferred BEGIN" begin
    @testset "commit and rollback" begin
        conn = connect()
        for begin_transaction in (f -> Postgres.transaction(_ -> f(), conn; defer_begin=true),
                                  f -> DBInterface.transaction(f, conn; defer_begin=true))
            begin_transaction(() -> (insert(conn, 1); @test(isempty(rows())); insert(conn, 2)))
            @test rows() == [1, 2]
            delete_rows()
            @test_throws ErrorException begin_transaction(() -> (insert(conn, 1); error("stop")))
            @test isempty(rows())
        end
        # the first statement sees the mode, also when it sets one itself
        Postgres.transaction(conn; defer_begin=true, mode="ISOLATION LEVEL SERIALIZABLE") do tx
            @test scalar(tx, "SELECT current_setting('transaction_isolation')") == "serializable"
        end
        Postgres.transaction(conn; defer_begin=true) do tx
            DBInterface.execute(tx, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            @test scalar(tx, "SELECT current_setting('transaction_isolation')") == "repeatable read"
        end
        still_usable(conn)
        close(conn)
    end

    # The server must skip the statement sent behind a BEGIN that fails, and
    # the driver must refuse the rest of the block.
    @testset "BEGIN fails before $name" for (name, use) in (
            "execute" => conn -> insert(conn, 1),
            "a cache miss" => conn -> DBInterface.execute(conn, "INSERT INTO deferred_begin VALUES (1)"; prepare=true),
            "a cache hit" => conn -> DBInterface.execute(conn, raw"INSERT INTO deferred_begin VALUES ($1)", (1,); prepare=true),
            "a batch" => conn -> (b = Postgres.Batch(conn); Postgres.queue!(b, "INSERT INTO deferred_begin VALUES (1)"); Postgres.run!(b)),
            "execute_script" => conn -> Postgres.execute_script(conn, "INSERT INTO deferred_begin VALUES (1)"),
            "copy_from" => conn -> Postgres.copy_from(conn, "COPY deferred_begin FROM STDIN", "1\n"),
            "a nested transaction" => conn -> Postgres.transaction(tx -> insert(tx, 1), conn))
        conn = connect()
        DBInterface.execute(conn, raw"INSERT INTO deferred_begin VALUES ($1)", (0,); prepare=true)
        delete_rows()
        cached = length(conn.statements)
        for finish in (Postgres.commit, Postgres.rollback)
            Postgres.start_transaction(conn; defer_begin=true, mode="ISOLATION LEVEL NONSENSE")
            @test outcome(() -> use(conn)) == "42601"
            @test begin_state(conn) == DEFERRED_STATES.failed
            @test isopen(conn)
            @test length(conn.statements) == cached # not taken for a rejected statement
            for later in (() -> insert(conn, 2), () -> use(conn), () -> DBInterface.prepare(conn, "SELECT 5"),
                          () -> Postgres.cursor(conn, "INSERT INTO deferred_begin VALUES (3) RETURNING id"),
                          () -> Postgres.start_transaction(conn), () -> DBInterface.execute(conn, "ROLLBACK"))
                @test connect_err(later) isa Postgres.PostgresInterfaceError
            end
            if finish === Postgres.commit
                @test connect_err(() -> finish(conn)) isa Postgres.PostgresInterfaceError
            else
                @test finish(conn) === conn
            end
            @test !Postgres.in_transaction(conn)
            @test isempty(rows())
        end
        # the whole block fails even when its body swallows the error
        @test connect_err(() -> Postgres.transaction(tx -> (connect_err(() -> use(tx)); 1), conn; defer_begin=true,
                                                     mode="ISOLATION LEVEL NONSENSE")) isa Postgres.PostgresInterfaceError
        still_usable(conn)
        close(conn)
    end

    @testset "the first statement fails" begin
        for defer_begin in (false, true)
            conn = connect()
            Postgres.start_transaction(conn; defer_begin)
            @test outcome(() -> DBInterface.execute(conn, "SELECT 1/0")) == "22012"
            @test outcome(() -> insert(conn, 1)) == "25P02"
            @test connect_err(() -> Postgres.commit(conn)) isa Postgres.PostgresInterfaceError
            Postgres.start_transaction(conn; defer_begin)
            @test outcome(() -> DBInterface.execute(conn, "SELEC 1")) == "42601" # fails in Parse
            @test conn.server_in_transaction
            @test outcome(() -> insert(conn, 1)) == "25P02"
            Postgres.rollback(conn)
            @test isempty(rows())
            still_usable(conn)
            close(conn)
        end
    end

    @testset "wrong parameter count first, cache $(hit ? "hit" : "miss")" for hit in (true, false), params in ((), (1,), (1, 2, 3))
        conn = connect()
        sql = raw"INSERT INTO deferred_begin VALUES ($1), ($2)"
        hit && DBInterface.execute(conn, sql, (7, 8); prepare=true)
        delete_rows()
        Postgres.start_transaction(conn; defer_begin=true)
        @test connect_err(() -> DBInterface.execute(conn, sql, params; prepare=true)) isa Postgres.PostgresInterfaceError
        # a hit is refused locally: BEGIN is still owed
        @test begin_state(conn) == (hit ? DEFERRED_STATES.pending : DEFERRED_STATES.none)
        @test outcome(() -> insert(conn, 1)) == (hit ? "" : "25P02")
        @test isempty(rows())
        Postgres.rollback(conn)
        @test isempty(rows())
        still_usable(conn)
        close(conn)
    end
    @testset "a parameter that cannot be encoded first" begin
        conn = connect()
        Postgres.start_transaction(conn; defer_begin=true)
        @test connect_err(() -> DBInterface.execute(conn, "SELECT '\0'")) isa Postgres.PostgresInterfaceError
        @test connect_err(() -> DBInterface.execute(conn, raw"SELECT $1", fill(1, 65536))) isa Postgres.PostgresInterfaceError
        @test begin_state(conn) == DEFERRED_STATES.pending
        insert(conn, 1)
        Postgres.rollback(conn)
        @test isempty(rows())
        close(conn)
    end

    # Converting a parameter can run a statement on the same connection, after
    # the driver has checked the connection for the outer one.
    @testset "a parameter that uses the connection, $name" for (name, use) in (
            "unnamed" => (conn, sql, params) -> DBInterface.execute(conn, sql, params),
            "cache miss" => (conn, sql, params) -> DBInterface.execute(conn, sql * " ", params; prepare=true),
            "generator" => (conn, sql, params) -> DBInterface.execute(conn, sql, (p for p in params); prepare=true),
            "cache hit" => (conn, sql, params) -> DBInterface.execute(conn, sql, params; prepare=true),
            "statement" => (conn, sql, params) -> DBInterface.execute(PREPARED_STATEMENT[], params))
        sql = raw"INSERT INTO deferred_begin VALUES ($1)"
        conn = connect()
        DBInterface.execute(conn, sql, (7,); prepare=true)
        PREPARED_STATEMENT[] = DBInterface.prepare(conn, sql)
        delete_rows()
        query() = DBInterface.execute(conn, "SELECT 1")
        # the inner statement carries a BEGIN that works: the outer one joins
        Postgres.start_transaction(conn; defer_begin=true)
        use(conn, sql, (ReentrantParameter(query),))
        @test isempty(rows())
        Postgres.rollback(conn)
        @test isempty(rows())
        # ... and one that the server refuses
        Postgres.start_transaction(conn; defer_begin=true, mode="ISOLATION LEVEL NONSENSE")
        @test connect_err(() -> use(conn, sql, (ReentrantParameter(query),))) isa Postgres.PostgresInterfaceError
        @test begin_state(conn) == DEFERRED_STATES.failed
        @test isempty(rows())
        Postgres.rollback(conn)
        @test isempty(rows())
        still_usable(conn)
        # ... and one that was interrupted around its write
        Postgres.start_transaction(conn; defer_begin=true)
        interrupted() = (conn.deferred_begin.state = DEFERRED_STATES.in_flight)
        err = connect_err(() -> use(conn, sql, (ReentrantParameter(interrupted),)))
        @test err isa Postgres.PostgresInterfaceError
        @test occursin("closed or disconnected", sprint(showerror, err))
        @test !isopen(conn)
        @test isempty(rows())
        @test connect_err(query) isa Postgres.PostgresInterfaceError
        close(conn)
    end

    # The same, when what runs inside the operation ends the transaction, or
    # starts another: rows and errors must be those of today's BEGIN.
    @testset "an operation whose user code $action" for (action, use) in (
            "queries" => (conn, defer_begin) -> DBInterface.execute(conn, "SELECT 1"),
            "writes" => (conn, defer_begin) -> DBInterface.execute(conn, "INSERT INTO deferred_begin VALUES (50)"),
            "rolls back" => (conn, defer_begin) -> Postgres.rollback(conn),
            "commits" => (conn, defer_begin) -> Postgres.commit(conn),
            "sends ROLLBACK" => (conn, defer_begin) -> DBInterface.execute(conn, "ROLLBACK"),
            "starts a transaction" => (conn, defer_begin) -> Postgres.start_transaction(conn; defer_begin),
            "rolls back and starts again" => (conn, defer_begin) -> (Postgres.rollback(conn); Postgres.start_transaction(conn; defer_begin)),
            "commits and starts again" => (conn, defer_begin) -> (Postgres.commit(conn); Postgres.start_transaction(conn; defer_begin)))
        sql = raw"INSERT INTO deferred_begin VALUES ($1)"
        returning = sql * " RETURNING id"
        quiet = Base.CoreLogging.NullLogger()
        logged(f, use, n) = Base.CoreLogging.with_logger(f, ReentrantLogger(use, n))
        operations = Any[
            (conn, inner) -> DBInterface.execute(conn, sql, (ReentrantParameter(inner),)),
            (conn, inner) -> DBInterface.execute(conn, sql, (ReentrantParameter(inner),); prepare=true),
            (conn, inner) -> collect(Postgres.cursor(conn, returning, (ReentrantParameter(inner),))),
            (conn, inner) -> collect(Postgres.cursor(DBInterface.prepare(conn, returning), (ReentrantParameter(inner),))),
            (conn, inner) -> DBInterface.executemany(conn, sql, ([ReentrantParameter(inner)],))]
        for n in 1:5
            push!(operations, (conn, inner) -> logged(() -> DBInterface.execute(conn, sql, ("1",); debug=true), inner, n))
        end
        push!(operations, (conn, inner) -> logged(() -> Postgres.execute_script(conn, "INSERT INTO deferred_begin VALUES (1)"; debug=true), inner, 1))
        for (i, operation) in enumerate(operations), started in (true, false)
            seen = map((false, true)) do defer_begin
                conn = connect()
                delete_rows()
                steps = Any[]
                started && Postgres.start_transaction(conn; defer_begin)
                Base.CoreLogging.with_logger(quiet) do
                    push!(steps, outcome(() -> operation(conn, () -> use(conn, defer_begin))))
                    push!(steps, rows(), Postgres.in_transaction(conn))
                    push!(steps, outcome(() -> insert(conn, 2)), rows())
                    push!(steps, outcome(() -> Postgres.rollback(conn)), rows())
                end
                close(conn)
                push!(steps, rows())
            end
            @test (i, started, seen[1]) == (i, started, seen[2])
        end
        delete_rows()
    end

    # Every sequence of transaction control inside the block must leave the
    # same rows, and throw the same errors, as with today's BEGIN.
    @testset "transaction control in every order" begin
        operations = (
            start = conn -> Postgres.start_transaction(conn),
            start_deferred = conn -> Postgres.start_transaction(conn; defer_begin=true),
            nested = conn -> Postgres.transaction(tx -> insert(tx, 50), conn),
            commit = Postgres.commit,
            rollback = Postgres.rollback,
            raw_begin = conn -> DBInterface.execute(conn, "BEGIN"),
            raw_commit = conn -> DBInterface.execute(conn, "COMMIT"),
            raw_rollback = conn -> DBInterface.execute(conn, "ROLLBACK"))
        function run_sequence(conn, names, defer_begin, write_first)
            delete_rows()
            outcomes = String[]
            Postgres.start_transaction(conn; defer_begin)
            write_first && push!(outcomes, outcome(() -> insert(conn, 1)))
            for (i, name) in enumerate(names)
                push!(outcomes, outcome(() -> operations[name](conn)))
                push!(outcomes, outcome(() -> insert(conn, 1 + i)))
                append!(outcomes, string.(rows()))
            end
            # A raw COMMIT or ROLLBACK also ends the savepoints, and the
            # driver then cannot release them: stop trying after a few.
            for _ in 1:4
                Postgres.in_transaction(conn) && push!(outcomes, outcome(() -> Postgres.commit(conn)))
            end
            conn.server_in_transaction && DBInterface.execute(conn, "COMMIT")
            Postgres.clear_transaction_state!(conn)
            kept = rows()
            insert(conn, 90)
            return outcomes, kept, rows()
        end
        quiet = Base.CoreLogging.NullLogger()
        today, deferred = connect(), connect()
        different = Any[]
        compared = 0
        for first_op in keys(operations), second_op in keys(operations), third_op in keys(operations), write_first in (false, true)
            names = (first_op, second_op, third_op)
            expected, actual = Base.CoreLogging.with_logger(quiet) do
                run_sequence(today, names, false, write_first), run_sequence(deferred, names, true, write_first)
            end
            compared += 1
            (expected == actual && 90 in actual[3]) || push!(different, (names, write_first, expected, actual))
        end
        @test compared == 1024
        @test isempty(different)
        isempty(different) || @info "first difference" length(different) first(different)
        close(today)
        close(deferred)
        delete_rows()
    end

    # Each call is the first in the block. Whatever it writes is gone after the
    # rollback, and it left a transaction open unless it ran no SQL.
    @testset "first call: $name" for (name, use, leaves) in (
            ("execute", conn -> insert(conn, 1), :none),
            ("execute, cache miss", conn -> DBInterface.execute(conn, "INSERT INTO deferred_begin VALUES (1)"; prepare=true), :none),
            ("execute, full cache", conn -> DBInterface.execute(conn, "INSERT INTO deferred_begin VALUES (2)"; prepare=true), :none),
            ("prepare", conn -> DBInterface.prepare(conn, "INSERT INTO deferred_begin VALUES (1)"), :none),
            ("prepare, cached", conn -> DBInterface.prepare(conn, "SELECT 1"), :pending),
            ("prepared statement", conn -> DBInterface.execute(DBInterface.prepare(conn, "SELECT 1")), :none),
            ("executemany", conn -> DBInterface.executemany(conn, raw"INSERT INTO deferred_begin VALUES ($1)", ([1, 2, 3],)), :none),
            ("executemultiple", conn -> collect(DBInterface.executemultiple(conn, "INSERT INTO deferred_begin VALUES (1) RETURNING id", ())), :none),
            ("batch", conn -> (b = Postgres.Batch(conn); Postgres.queue!(b, "INSERT INTO deferred_begin VALUES (1)");
                               Postgres.queue!(b, "INSERT INTO deferred_begin VALUES (2)"); Postgres.run!(b)), :none),
            ("batch, prepared", conn -> (b = Postgres.Batch(conn; prepare=true); Postgres.queue!(b, "INSERT INTO deferred_begin VALUES (1)"); Postgres.run!(b)), :none),
            ("batch, several writes", conn -> (b = Postgres.Batch(conn); for i in 1:5
                Postgres.queue!(b, raw"INSERT INTO deferred_begin SELECT length($1)", (repeat("x", 20_000),)); end; Postgres.run!(b)), :none),
            ("empty batch", conn -> Postgres.run!(Postgres.Batch(conn)), :pending),
            ("cursor", conn -> collect(Postgres.cursor(conn, "INSERT INTO deferred_begin VALUES (1) RETURNING id")), :none),
            ("cursor, fetched in parts", conn -> collect(Postgres.cursor(conn, "SELECT generate_series(1, 9)"; fetchsize=2)), :none),
            ("copy_from", conn -> Postgres.copy_from(conn, "COPY deferred_begin FROM STDIN", "1\n2\n"), :none),
            ("copy_to", conn -> Postgres.copy_to(conn, "COPY deferred_begin TO STDOUT"), :none),
            ("load!", conn -> Postgres.load!((id=Int32[1, 2],), conn, "deferred_begin"), :none),
            ("execute_script", conn -> Postgres.execute_script(conn, "INSERT INTO deferred_begin VALUES (1); INSERT INTO deferred_begin VALUES (2)"), :none),
            ("raw SAVEPOINT", conn -> (DBInterface.execute(conn, "SAVEPOINT s"); insert(conn, 1); DBInterface.execute(conn, "RELEASE SAVEPOINT s")), :none),
            ("nested transaction", conn -> Postgres.transaction(tx -> insert(tx, 1), conn), :none),
            ("nested deferred transaction", conn -> Postgres.transaction(tx -> insert(tx, 1), conn; defer_begin=true), :none),
            ("listen!", conn -> Postgres.listen!(conn, "deferred"), :none),
            ("unlisten!", conn -> Postgres.unlisten!(conn, "deferred"), :none),
            ("notify!", conn -> Postgres.notify!(conn, "deferred"), :none),
            ("describe", conn -> Postgres.describe(conn, "deferred_begin"), :none),
            ("wait_for_notification", conn -> Postgres.wait_for_notification(conn; timeout=0.05), :none),
            ("isvalid", conn -> Postgres.isvalid(conn), :pending),
            ("clear_statement_cache!", conn -> Postgres.clear_statement_cache!(conn), :pending),
            ("set_statement_cache_maxsize!", conn -> Postgres.set_statement_cache_maxsize!(conn, 1), :pending),
            ("cancel_query!", conn -> Postgres.cancel_query!(conn), :pending))
        conn = connect(statement_cache_maxsize=startswith(name, "execute, full") ? 1 : 100)
        DBInterface.execute(conn, "SELECT 1"; prepare=true)
        pid = scalar(conn, "SELECT pg_backend_pid()")
        Postgres.start_transaction(conn; defer_begin=true)
        @test outcome(() -> use(conn)) == ""
        @test begin_state(conn) == DEFERRED_STATES[leaves]
        open_transactions = scalar(witness, "SELECT count(*)::int FROM pg_stat_activity WHERE pid = $pid AND state = 'idle in transaction'")
        @test open_transactions == (leaves === :none ? 1 : 0)
        @test conn.server_in_transaction == (leaves === :none)
        insert(conn, 5)
        Postgres.rollback(conn)
        @test isempty(rows())
        still_usable(conn)
        close(conn)
    end
    @testset "calls refused inside a transaction" begin
        conn = connect()
        for (use, text) in ((c -> DBInterface.execute(c, "INSERT INTO deferred_begin VALUES (1); INSERT INTO deferred_begin VALUES (2)"), "42601"),
                            (c -> DBInterface.execute(c, "COPY deferred_begin FROM STDIN"), "Postgres.PostgresInterfaceError"),
                            (c -> DBInterface.execute(c, "VACUUM deferred_begin"), "25001"))
            codes = map((false, true)) do defer_begin
                Postgres.start_transaction(conn; defer_begin)
                first_error = outcome(() -> use(conn))
                later = outcome(() -> insert(conn, 1))
                Postgres.rollback(conn)
                (first_error, later)
            end
            @test codes[1] == codes[2] == (text, "25P02")
            @test isempty(rows())
        end
        Postgres.start_transaction(conn; defer_begin=true)
        @test_throws Postgres.PostgresInterfaceError Postgres.set_statement_timeout!(conn, 5)
        Postgres.rollback(conn)
        @test_throws ArgumentError Postgres.start_transaction(conn; defer_begin=true, mode="READ ONLY; SELECT 1")
        @test !Postgres.in_transaction(conn)
        still_usable(conn)
        close(conn)
    end
    @testset "inside a raw transaction" begin
        conn = connect()
        DBInterface.execute(conn, "BEGIN")
        Postgres.transaction(tx -> insert(tx, 1), conn; defer_begin=true)
        @test isempty(rows())
        DBInterface.execute(conn, "ROLLBACK")
        @test isempty(rows())
        still_usable(conn)
        close(conn)
    end
    @testset "a statement prepared before a reconnect" begin
        conn = connect(reconnect=true)
        stmt = DBInterface.prepare(conn, raw"INSERT INTO deferred_begin VALUES ($1)")
        close(conn.socket)
        @test_logs (:warn, r"reconnected") Postgres.start_transaction(conn; defer_begin=true)
        DBInterface.execute(stmt, (1,))
        @test conn.server_in_transaction
        Postgres.rollback(conn)
        @test isempty(rows())
        close(conn)
    end

    @testset "cancel_query! does not wait" begin
        conn = connect()
        waiting(pid, event) = timedwait(10.0; pollint=0.02) do
            scalar(witness, "SELECT count(*)::int FROM pg_stat_activity WHERE pid = $pid AND $event") == 1
        end
        pid = scalar(conn, "SELECT pg_backend_pid()")
        Postgres.start_transaction(conn; defer_begin=true)
        running = Threads.@spawn outcome(() -> DBInterface.execute(conn, "SELECT pg_sleep(30)"))
        @test waiting(pid, "wait_event = 'PgSleep'") == :ok
        seconds = @elapsed Postgres.cancel_query!(conn)
        @test fetch(running) == "57014"
        @test seconds < 5
        @test outcome(() -> insert(conn, 1)) == "25P02"
        Postgres.rollback(conn)
        @test isempty(rows())
        still_usable(conn)
        close(conn)
    end

    @testset "a second task waits while BEGIN fails" begin
        for _ in 1:50
            conn = connect()
            Postgres.start_transaction(conn; defer_begin=true, mode="ISOLATION LEVEL NONSENSE")
            lock(conn.lock)
            tasks = [Threads.@spawn outcome(() -> insert(conn, i)) for i in 1:2]
            sleep(0.005)
            unlock(conn.lock)
            @test sort(fetch.(tasks)) == ["42601", "Postgres.PostgresInterfaceError"]
            @test isempty(rows())
            Postgres.rollback(conn)
            close(conn)
        end
    end

    @testset "the server ends the session" begin
        for when in (:pending, :open)
            conn = connect(reconnect=true)
            pid = scalar(conn, "SELECT pg_backend_pid()")
            Postgres.start_transaction(conn; defer_begin=true)
            when === :open && insert(conn, 1)
            scalar(witness, "SELECT pg_terminate_backend($pid)")
            @test wait_for_backend_exit(witness, pid)
            @test connect_err(() -> insert(conn, 2)) !== nothing
            @test connect_err(() -> insert(conn, 3)) isa Postgres.PostgresInterfaceError
            @test connect_err(() -> Postgres.commit(conn)) isa Postgres.PostgresInterfaceError
            @test isempty(rows())
            Base.CoreLogging.with_logger(() -> still_usable(conn), Base.CoreLogging.NullLogger())
            close(conn)
        end
    end

    @testset "back to the pool" begin
        pool = Postgres.ConnectionPool(connect; limit=1)
        for prepare_state in (conn -> nothing, conn -> insert(conn, 1),
                              conn -> connect_err(() -> DBInterface.execute(conn, "SELECT 1/0")))
            conn = Postgres.acquire(pool)
            Postgres.start_transaction(conn; defer_begin=true)
            prepare_state(conn)
            Postgres.release(pool, conn)
            next = Postgres.acquire(pool)
            @test next === conn
            @test !Postgres.in_transaction(next)
            @test begin_state(next) == DEFERRED_STATES.none
            still_usable(next)
            Postgres.release(pool, next)
        end
        conn = Postgres.acquire(pool)
        Postgres.start_transaction(conn; defer_begin=true, mode="ISOLATION LEVEL NONSENSE")
        connect_err(() -> insert(conn, 1))
        Postgres.release(pool, conn)
        Postgres.with_connection(still_usable, pool)
        close(pool)
        # the scoped pool retires a connection that still has a transaction
        Postgres.with_db_pool(cfg.host, cfg.user, cfg.password, cfg.dbname, cfg.port; limit=1) do
            Postgres.with_db_connection() do
                Postgres.start_transaction(Postgres.current_connection(); defer_begin=true)
            end
            Postgres.execute("INSERT INTO deferred_begin VALUES (1)")
            @test rows() == [1]
            delete_rows()
            # scoped calls on a connection that owes a BEGIN join its transaction
            Postgres.with_db_connection() do
                conn = Postgres.current_connection()
                Postgres.start_transaction(conn; defer_begin=true)
                Postgres.execute("INSERT INTO deferred_begin VALUES (1)")
                Postgres.transaction(() -> Postgres.execute("INSERT INTO deferred_begin VALUES (2)"))
                Postgres.rollback(conn)
            end
            @test isempty(rows())
        end
    end
    # Compared with the server after every step: a second connection reads the
    # session's state, so the answer is not checked against the driver itself.
    @testset "transaction_status, statement cache $maxsize" for maxsize in (0, 100)
        conn = connect(statement_cache_maxsize=maxsize)
        pid = scalar(conn, "SELECT pg_backend_pid()")
        server() = scalar(witness, "SELECT state FROM pg_stat_activity WHERE pid = $pid")
        run(sql) = outcome(() -> DBInterface.execute(conn, sql))
        function check(status, state)
            @test Postgres.transaction_status(conn) === status
            @test timedwait(() -> server() == state, 5.0; pollint=0.01) == :ok
        end
        open, aborted = "idle in transaction", "idle in transaction (aborted)"
        check(:idle, "idle")
        @test run("SELECT 1/0") == "22012"
        check(:idle, "idle")
        for defer_begin in (false, true), finish in (Postgres.commit, Postgres.rollback)
            Postgres.start_transaction(conn; defer_begin)
            defer_begin ? check(:deferred, "idle") : check(:active, open)
            insert(conn, 1)
            check(:active, open)
            finish(conn)
            check(:idle, "idle")
            delete_rows()
        end
        # an error, a savepoint that undoes it, and an error that COMMIT meets
        Postgres.start_transaction(conn; defer_begin=true)
        run("SAVEPOINT a")
        check(:active, open)
        @test run("SELECT 1/0") == "22012"
        check(:failed, aborted)
        @test run("SELECT 1") == "25P02"
        check(:failed, aborted)
        run("ROLLBACK TO SAVEPOINT a")
        check(:active, open)
        @test outcome(() -> insert(conn, "x")) != ""
        check(:failed, aborted)
        @test_throws "completed ROLLBACK" Postgres.commit(conn)
        check(:idle, "idle")
        # a refused BEGIN: the server has no transaction, and this one cannot go on
        Postgres.start_transaction(conn; defer_begin=true, mode="ISOLATION LEVEL NONSENSE")
        check(:deferred, "idle")
        @test outcome(() -> insert(conn, 1)) == "42601"
        check(:failed, "idle")
        Postgres.rollback(conn)
        check(:idle, "idle")
        # the other ways to run SQL report it too
        Postgres.start_transaction(conn; defer_begin=true)
        Postgres.copy_from(conn, "COPY deferred_begin FROM STDIN", "7\n")
        check(:active, open)
        @test connect_err(() -> Postgres.copy_from(conn, "COPY deferred_begin FROM STDIN", "x\n")) isa Postgres.Error
        check(:failed, aborted)
        Postgres.rollback(conn)
        Postgres.execute_script(conn, "BEGIN; SELECT 1")
        check(:active, open)
        Postgres.execute_script(conn, "COMMIT")
        # raw control, which Postgres.in_transaction does not see
        run("BEGIN")
        check(:active, open)
        @test !Postgres.in_transaction(conn)
        run("SELECT 1/0")
        check(:failed, aborted)
        run("COMMIT")
        check(:idle, "idle")
        # lost: nothing is known any more
        Postgres.start_transaction(conn)
        scalar(witness, "SELECT pg_terminate_backend($pid)")
        @test wait_for_backend_exit(witness, pid)
        run("SELECT 1")
        @test Postgres.transaction_status(conn) === :unknown
        connect_err(() -> Postgres.rollback(conn))
        @test isempty(rows())
        close(conn)
    end
    DBInterface.execute(witness, "DROP TABLE deferred_begin")
    close(witness)
end
end
