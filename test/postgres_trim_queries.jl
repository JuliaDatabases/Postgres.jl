using Dates
using DBInterface
using Postgres
using StructUtils
using UUIDs

@enum TrimStatus trim_active trim_paused

struct TrimId
    profile_id::Int32
end

StructUtils.@tags struct TrimProfile
    profileId::Int32 &(postgres=(name=:profile_id,),)
    displayName::String &(postgres=(name=:display_name,),)
    nickname::Union{Nothing, String}
    createdAt::DateTime &(postgres=(name=:created_at,),)
    deletedAt::Union{Nothing, DateTime} &(postgres=(name=:deleted_at,),)
    birthday::Union{Nothing, Date}
    active::Bool
    score::Union{Missing, Int32}
    balance::Float64
    status::TrimStatus
    uid::UUID
    flags::Vector{Int32}
    tags::Vector{String}
    settings::String
end

struct TrimTotals
    total::Int64
    rows::Union{Nothing, Int64}
end

struct TrimCompatibility
    float4_int::Int64
    float8_int::Union{Nothing, Int64}
    absent_int::Union{Missing, Int64}
    widened::Float64
    integers::Vector{Int64}
    octets::Vector{UInt8}
    widened_array::Vector{Float64}
    clock::Time
    maybe_clock::Union{Nothing, Time}
    absent_clock::Union{Missing, Time}
    clocks::Vector{Time}
    json_null::Union{Nothing, String}
    sql_null::Union{Nothing, String}
end

const TRIM_PROFILE_SELECT = """
    SELECT profile_id, display_name, nickname, created_at, deleted_at, birthday, active,
           score, balance, status, uid, flags, tags, settings
    FROM trim_compile_profiles
    """

function _postgres_trim_connect()
    port = Base.parse(Int, get(ENV, "POSTGRES_TRIM_PORT", "5432"))
    return DBInterface.connect(
        Postgres.Connection,
        get(ENV, "POSTGRES_TRIM_HOST", "127.0.0.1"),
        get(ENV, "POSTGRES_TRIM_USER", "postgres"),
        get(ENV, "POSTGRES_TRIM_PASSWORD", "postgres");
        dbname=get(ENV, "POSTGRES_TRIM_DBNAME", "postgres"),
        port=port,
        sslmode="disable",
        connect_timeout=5,
        application_name="postgres_trim",
        options="-c search_path=public -c timezone=UTC",
        statement_timeout=30_000,
        read_timeout=60,
        statement_cache_maxsize=4,
    )
end

function _check(cond::Bool, msg::String)::Nothing
    cond || error(msg)
    return nothing
end

function _check_profile(p::TrimProfile, id::Int32, name::String)::Nothing
    _check(p.profileId == id, "unexpected profile id")
    _check(p.displayName == name, "unexpected profile name")
    _check(p.active, "expected active profile")
    _check(!isempty(p.flags) && !isempty(p.tags), "expected non-empty arrays")
    _check(startswith(p.settings, "{"), "expected jsonb text in a String field")
    return nothing
end

function _check_scoped_queries(conn)::Nothing
    Postgres.with_db_pool(conn.host, conn.user, something(conn.password, ""), conn.dbname, conn.port;
                          limit = 2, lock_timeout_ms = 1234, read_timeout_seconds = 60) do
        Postgres.with_query_counter() do
            row = Postgres.read_snapshot() do
                Postgres.savepoint() do
                    Postgres.query(TrimId, raw"SELECT $1::integer AS profile_id", (42,))
                end
            end
            _check(row !== nothing && row.profile_id == 42, "unexpected scoped row")
            rows = fetch(Postgres.spawn_queryall(TrimId, raw"SELECT unnest($1::int[]) AS profile_id", ([1, 2],)))
            _check(length(rows) == 2 && rows[2].profile_id == 2, "unexpected spawned rows")
            _check(Postgres.query_count() == 2, "unexpected scoped query count")
        end
        Postgres.execute("SELECT 1")
        _check(Postgres.pool_stats().in_use == 0, "scoped checkout leaked")
        _check(Postgres.invalidate_schema!(conn.dbname).closed_idle == 1, "idle session not retired")
    end
    return nothing
end

function run_postgres_trim_queries()::Nothing
    conn = _postgres_trim_connect()
    try
        # On Julia 1.12 and 1.13, inserting a ScopedValue can dispatch
        # dynamically in Base.HashArrayMappedTries on a hash collision.
        @static if VERSION >= v"1.14.0-beta2"
            _check_scoped_queries(conn)
        end
        row = only(DBInterface.execute(conn, "SELECT interval '2 days 03:00:00' AS span"))
        interval = Postgres.getdata(row)[1]
        _check(interval isa Dates.CompoundPeriod && length(Dates.periods(interval)) == 2 &&
               Dates.periods(interval)[1] === Day(2) && Dates.periods(interval)[2] === Hour(3),
               "unexpected interval components")
        bindings = Postgres._normalize_params((Int32(1), nothing, Date(2026, 1, 1), ["a", "b"]))
        _check(bindings[1] === "1" && ismissing(bindings[2]) && bindings[3] === "2026-01-01",
               "unexpected scoped parameter encoding")
        DBInterface.execute(conn, "SET TimeZone = 'Asia/Kolkata'")
        compat = DBInterface.execute(conn, """
            SELECT 1e15::float4 AS float4_int, 1e15::float8 AS float8_int,
                   NULL::float8 AS absent_int, 0.1::float4 AS widened,
                   ARRAY[1e15::float4, -1e15::float4] AS integers,
                   ARRAY[100::float4] AS octets,
                   ARRAY[0.1::float4] AS widened_array,
                   '1969-12-31 23:59:59.999999'::timestamp AS clock,
                   '1800-01-01 00:00:00.123456+00'::timestamptz AS maybe_clock,
                   NULL::timestamp AS absent_clock,
                   ARRAY['1970-01-01 05:21:09.999999+05:21:10'::timestamptz] AS clocks,
                   'null'::jsonb AS json_null, NULL::jsonb AS sql_null
            """, (), TrimCompatibility)
        _check(compat.float4_int == 999999986991104 && compat.float8_int === Int64(1000000000000000), "unexpected exponent conversion")
        _check(compat.absent_int === missing, "unexpected nullable integer")
        _check(compat.widened === Float64(0.1f0) && compat.widened_array == [Float64(0.1f0)], "lost float4 precision")
        _check(compat.integers == Int64[999999986991104, -999999986991104], "unexpected exponent array conversion")
        _check(compat.octets == UInt8[100], "unexpected unsigned array conversion")
        _check(compat.clock === Time(23, 59, 59, 999, 999) && compat.clocks == [compat.clock], "lost timestamp time precision")
        _check(compat.maybe_clock === Time(0, 0, 0, 123, 456) && compat.absent_clock === missing, "unexpected timestamp offset or NULL")
        _check(compat.json_null === "null" && compat.sql_null === nothing, "confused JSON null with SQL NULL")
        DBInterface.execute(conn, "RESET TimeZone")
        DBInterface.execute(conn, "DROP TYPE IF EXISTS trim_status")
        DBInterface.execute(conn, "CREATE TYPE trim_status AS ENUM ('trim_active', 'trim_paused')")
        DBInterface.execute(conn, """
            CREATE TEMP TABLE trim_compile_profiles (
                profile_id integer PRIMARY KEY,
                display_name text NOT NULL,
                nickname text,
                created_at timestamp NOT NULL,
                deleted_at timestamptz,
                birthday date,
                active boolean NOT NULL,
                score integer,
                balance numeric(10, 2) NOT NULL,
                status trim_status NOT NULL,
                uid uuid NOT NULL,
                flags integer[] NOT NULL,
                tags text[] NOT NULL,
                settings jsonb NOT NULL
            )
            """)
        insert_sql = raw"""
            INSERT INTO trim_compile_profiles VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9::numeric, $10::trim_status, $11,
                $12::integer[], $13::text[], $14::jsonb
            )
            RETURNING profile_id
            """
        first_id = DBInterface.execute(conn, insert_sql, (
                Int32(1), "Ada", "ada", DateTime(2024, 1, 2, 3, 4, 5), missing, Date(1815, 12, 10), true,
                Int32(99), "12.50", "trim_active", UUID("12345678-1234-5678-1234-567812345678"),
                "{1,2,3}", "{math,poetry}", "{\"theme\": \"dark\"}",
            ), TrimId)
        _check(first_id.profile_id == 1, "unexpected inserted id")
        DBInterface.transaction(conn; mode="READ WRITE", defer_begin=true) do
            DBInterface.execute(conn, insert_sql, (
                Int32(2), "Grace", missing, DateTime(2024, 1, 3, 4, 5, 6), DateTime(2024, 2, 1), missing, true,
                missing, "0.00", "trim_paused", UUID("87654321-4321-8765-4321-876543218765"),
                "{4,5}", "{navy}", "{}",
            ))
        end

        stmt = DBInterface.prepare(conn, TRIM_PROFILE_SELECT * raw"WHERE profile_id = $1")
        try
            profile = DBInterface.execute(stmt, (Int32(1),), TrimProfile)
            _check_profile(profile, Int32(1), "Ada")
            _check(profile.nickname == "ada" && profile.deletedAt === nothing, "unexpected nullable fields")
            _check(profile.balance == 12.5 && profile.status == trim_active, "unexpected numeric or enum field")
        finally
            DBInterface.close!(stmt)
        end

        profiles = DBInterface.transaction(conn; mode="ISOLATION LEVEL REPEATABLE READ READ ONLY") do
            sql = TRIM_PROFILE_SELECT * raw"WHERE profile_id >= $1 ORDER BY profile_id"
            DBInterface.execute(conn, sql, (Int32(2),), Vector{TrimProfile}; prepare=true)
            DBInterface.execute(conn, sql, (Int32(1),), Vector{TrimProfile}; prepare=true)
        end
        _check(length(profiles) == 2, "expected two profiles")
        _check_profile(profiles[2], Int32(2), "Grace")
        _check(profiles[2].score === missing && profiles[2].deletedAt == DateTime(2024, 2, 1), "unexpected nullable fields")

        batch = Postgres.Batch(conn; prepare=true)
        batched_profile = Postgres.queue!(batch, TRIM_PROFILE_SELECT * raw"WHERE profile_id = $1", (Int32(1),), TrimProfile)
        batched_profiles = Postgres.queue!(batch, TRIM_PROFILE_SELECT * "ORDER BY profile_id", nothing, Vector{TrimProfile})
        batched_update = Postgres.queue!(batch, "UPDATE trim_compile_profiles SET nickname = nickname")
        _check_profile(fetch(batched_profile), Int32(1), "Ada")
        _check(length(fetch(batched_profiles)) == 2, "expected two batched profiles")
        _check(Postgres.rows_affected(fetch(batched_update)) == 2, "unexpected batched rows affected")

        totals = DBInterface.execute(conn,
            "SELECT sum(balance)::numeric(10, 2) AS total, count(*) AS rows FROM trim_compile_profiles WHERE balance = 0",
            (), TrimTotals)
        _check(totals.total == 0 && totals.rows == 1, "unexpected aggregate fields")

        result = DBInterface.execute(conn, "UPDATE trim_compile_profiles SET score = coalesce(score, 0) + 1")
        _check(Postgres.rows_affected(result) == 2, "unexpected rows affected")
        _check(occursin("UPDATE", Postgres.command_tag(result)), "unexpected command tag")
    finally
        DBInterface.close!(conn)
    end
    return nothing
end

function @main(args::Vector{String})::Cint
    run_postgres_trim_queries()
    return 0
end

Base.Experimental.entrypoint(main, (Vector{String},))
