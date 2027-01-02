# Manual

`using Postgres` re-exports `DBInterface`. Access package-specific APIs through the `Postgres.` namespace.

## Connecting

Use `DBInterface.connect` with either a PostgreSQL URI, a libpq-style keyword string, or explicit host/user/password arguments.

```julia
using Postgres, Tables

conn = DBInterface.connect(
    Postgres.Connection,
    "postgresql://postgres:postgres@127.0.0.1:5432/postgres?sslmode=disable",
)

DBInterface.close!(conn)
```

Keyword DSNs and environment defaults are also supported.

```julia
conn = DBInterface.connect(
    Postgres.Connection,
    "host=127.0.0.1 port=5432 user=postgres password=postgres dbname=postgres",
)
```

An invalid connection string throws an `ArgumentError`. To check one without
connecting or catching, use `Postgres.validate_dsn`. It returns `nothing`, or a
`Postgres.ConnectionParameterError` whose `reason` is `:unknown_key`,
`:invalid_value`, `:unsupported_ignored`, or `:malformed`, and whose `key` names
the parameter (or is `nothing` when there is none to name).

```julia
err = Postgres.validate_dsn("host=127.0.0.1 port=abc")
if err !== nothing && err.reason === :invalid_value
    println("invalid value for ", err.key)   # invalid value for port
end
```

Session defaults such as the schema search path are set with libpq's `options`
keyword (or the `PGOPTIONS` environment variable). The value is sent to the
server in the startup packet, so it also applies after an automatic reconnect.

```julia
conn = DBInterface.connect(
    Postgres.Connection,
    "host=127.0.0.1 user=postgres password=postgres dbname=postgres options='-c search_path=myschema'",
)
```

## Querying

`DBInterface.execute` returns a Tables.jl-compatible result. For small result sets, `Tables.rowtable` is a convenient way to materialize rows.

```julia
rows = Tables.rowtable(DBInterface.execute(conn, "SELECT 1 AS id, 'hello' AS label"))
row = only(rows)
@show row.id row.label
```

The result object can also be iterated directly.

```julia
for row in DBInterface.execute(conn, "SELECT generate_series(1, 3) AS n")
    @show row.n
end
```

PostgreSQL command completion metadata is available on the result.

```julia
result = DBInterface.execute(conn, "UPDATE items SET seen = true WHERE seen = false")
@show Postgres.command_tag(result)
@show Postgres.rows_affected(result)
```

## Typed Results With StructUtils

Postgres.jl result sets implement the StructUtils.jl interface. That means `DBInterface.execute` can deserialize rows directly into a target type instead of first materializing `Tables.rowtable` rows.

For a single-row query, pass a concrete struct type as the fourth argument. The query should return exactly one row.

```julia
using Postgres, StructUtils

struct CountRow
    count::Int
end

row = DBInterface.execute(conn, "SELECT count(*)::int AS count FROM users", (), CountRow)
@show row.count
```

For multi-row queries, pass a vector type.

```julia
struct UserName
    id::Int
    name::String
end

users = DBInterface.execute(conn, "SELECT id, name FROM users ORDER BY id", (), Vector{UserName})
```

StructUtils field tags let Julia models keep idiomatic field names while SQL keeps idiomatic column names. Tags for Postgres.jl live under the `postgres` namespace.

```julia
using Dates, Postgres, StructUtils

StructUtils.@tags struct ProfileSummary
    profileId::Int &(postgres=(name=:profile_id,),)
    firstName::Union{Missing, String} &(postgres=(name=:first_name,),)
    lastName::Union{Missing, String} &(postgres=(name=:last_name,),)
    createdAt::DateTime &(postgres=(name=:created_at,),)
end

profile = DBInterface.execute(conn, raw"""
    SELECT profile_id, first_name, last_name, created_at
    FROM profiles
    WHERE profile_id = $1
    """, (profile_id,), ProfileSummary)

profiles = DBInterface.execute(conn, """
    SELECT profile_id, first_name, last_name, created_at
    FROM profiles
    ORDER BY created_at DESC
    LIMIT 10
    """, (), Vector{ProfileSummary})
```

The `postgres=(name=:column_name,)` tag is only needed when a column should map to a differently named field. Columns such as `id` or `name` can be left untagged because they already match the Julia field name.

With the default `Postgres.PostgresStyle`, fields of common types are parsed from the column text by their declared type: strings, symbols, enums, integers, floats, `Bool`, `Char`, `Date`, `Time`, `DateTime`, `UUID`, `Vector{UInt8}`, lazy JSON, timestamps, decimals, vectors of these, and any of them in a `Union` with `Nothing` or `Missing`. A `String` field receives any column's text, so a `json` column reads as its JSON text. Integer fields accept integral `numeric` values such as `12.00`, and `Date` and `Time` fields over timestamp columns get the UTC date or time of day. A parser registered with `register_type!` still applies when it returns the field's type. These reads need no runtime dispatch, which `juliac --trim` builds require. Other field types, and fields read with a custom driver style, receive the value decoded for the column type.

### Driver Styles

Connection behavior such as query logging, server notices, and asynchronous
notifications is selected by a concrete driver style. Subtype
`Postgres.AbstractPostgresStyle`, overload the documented behavior hooks for
that style, and pass an instance with the `style` connection keyword. The
default `Postgres.PostgresStyle` keeps query logging disabled and reports
server notices through Julia's logger.

```julia
struct LoggingStyle <: Postgres.AbstractPostgresStyle end
Postgres.query_logging_enabled(::LoggingStyle) = true
Postgres.query_logger(::LoggingStyle, event::Symbol, info::NamedTuple) = @info "query" event info.success info.duration_ns
Postgres.notice_callback(::LoggingStyle, notice) = @info "notice" notice
Postgres.notification_callback(::LoggingStyle, notification) = @info "notification" notification

conn = DBInterface.connect(Postgres.Connection, "host=127.0.0.1 user=postgres dbname=postgres"; style=LoggingStyle())
```

`query_logger`'s `info` includes the SQL and the bound parameter values, so a logger that writes them out records whatever sensitive data those queries carry. Redact or omit `info.params` when the log destination is less trusted than the database itself.

```@docs
Postgres.AbstractPostgresStyle
Postgres.PostgresStyle
Postgres.query_logging_enabled
Postgres.query_logger
Postgres.notice_callback
Postgres.notification_callback
```

## Parameters And Prepared Statements

Use PostgreSQL placeholders (`$1`, `$2`, ...) and pass a tuple or other iterable of parameter values. Note the use of `raw"..."` strings so that `$1` is not treated as Julia string interpolation.

```julia
rows = Tables.rowtable(DBInterface.execute(conn, raw"SELECT $1::int + $2::int AS total", (20, 22)))
@show only(rows).total
```

`Float16` parameters and values sent by `Postgres.load!` are widened before
formatting so that `real` and `double precision` preserve their numeric value.

Prepared statements can be created explicitly. Postgres.jl caches their named
backend statements with LRU eviction while returning an independent handle to
each caller. Set `statement_cache_maxsize=0` to disable this cache.

If DDL or a `search_path` change alters a prepared statement's result
columns, PostgreSQL rejects its next execution with SQLSTATE `0A000` ("cached
plan must not change result type"). Postgres.jl then closes that server
statement, so the next execution of the same SQL, through a new or an existing
handle, prepares it again and reads the new columns.

```julia
stmt = DBInterface.prepare(conn, raw"SELECT $1::text AS value")
rows = Tables.rowtable(DBInterface.execute(stmt, ("prepared",)))
DBInterface.close!(stmt)
```

For repeated SQL, `prepare=true` uses the same cache without requiring a handle.
On a cache miss the driver prepares and executes the statement in one round
trip, including any eviction. A hit sends only Bind, Execute and Sync.
With `statement_cache_maxsize=0`, execution uses the usual unnamed statement.

```julia
row = only(DBInterface.execute(conn, raw"SELECT $1::int + 1 AS n", (41,); prepare=true))
```

On the first run, PostgreSQL checks the parameter count. A mismatch raises
`Postgres.PostgresInterfaceError` and leaves an open transaction failed until
rollback. On a cache hit the driver can reject the count before sending anything.
The driver never retries a failed execution. If the connection drops before
the reply arrives, a write may already have run.

Bulk inserts can use `DBInterface.executemany`.

```julia
DBInterface.execute(conn, "CREATE TEMP TABLE demo_many (id int, name text)")
stmt = DBInterface.prepare(conn, raw"INSERT INTO demo_many VALUES ($1, $2)")
DBInterface.executemany(stmt, ([1, 2, 3], ["a", "b", "c"]))
DBInterface.close!(stmt)
```

`executemany` runs all rows in one transaction, or in a savepoint when a
transaction is already open, so an error rolls back every row.

For `INSERT`, `UPDATE`, `DELETE`, and `MERGE` statements that return no rows,
with parameters given as `Vector` columns of fixed-width integers and floats,
`Bool`, strings, dates, times, `UUID`s, timestamps, decimals, `missing`, or
`Vector`s of these, rows are sent in groups of up to 64 without waiting for the
server after each row. Other statements and inputs, custom styles, debug mode,
and GSS-encrypted connections run one row at a time.

## Loading Tables

`Postgres.load!` writes any Tables.jl source (a `DataFrame`, `CSV.File`, a
`NamedTuple` of columns, another query's result) into a table, creating the
table from the source's column types if it does not exist. Rows are sent with
`COPY ... FROM STDIN` in one transaction, so a failure adds no rows.

```julia
using CSV
Postgres.load!(CSV.File("sales.csv"), conn, "sales")
Postgres.load!((id = [1, 2], payload = ["{}", "[]"]), conn, "events"; coltypes=Dict(:payload => "jsonb"))
CSV.File("more_sales.csv") |> Postgres.load!(conn, "sales")
```

## Transactions

Postgres.jl supports both its connection-passing helper and the DBInterface transaction API.

```julia
Postgres.transaction(conn) do tx
    DBInterface.execute(tx, "CREATE TEMP TABLE tx_demo (id int)")
    DBInterface.execute(tx, "INSERT INTO tx_demo VALUES (1)")
end
```

```julia
DBInterface.transaction(conn) do
    DBInterface.execute(conn, "INSERT INTO tx_demo VALUES (2)")
end
```

Nested transactions use savepoints.

`mode` supplies the SQL following `BEGIN`. Use a trusted constant without
semicolons. A nonempty mode is accepted only when starting the outermost
transaction. This example reads from a consistent snapshot.

```julia
DBInterface.transaction(conn; mode="ISOLATION LEVEL REPEATABLE READ READ ONLY") do
    DBInterface.execute(conn, "SELECT count(*) FROM tx_demo")
end
```

A transaction with one statement takes three round trips: `BEGIN`, the
statement and `COMMIT`. With `defer_begin=true`, `BEGIN` travels with the first
statement, which makes it two.

```julia
Postgres.transaction(conn; defer_begin=true) do tx
    DBInterface.execute(tx, "INSERT INTO tx_demo VALUES (3)")
end
```

If `BEGIN` fails, the server skips the statement sent behind it, and the driver
refuses the rest of the transaction. Keep these differences in mind:

- The transaction starts at its first statement, and so does `now()`.
- A lost connection or an invalid `mode` is reported by the first statement. The
  driver never reconnects or sends anything again inside the transaction.
- A transaction without statements sends nothing, so it reports nothing either.
- `COPY`, `execute_script` and nested transactions send `BEGIN` by itself first
  and save nothing.

`Postgres.transaction_status(conn)` tells, without a round trip, whether the
connection is `:idle`, `:deferred`, `:active`, `:failed` or `:unknown`. A
connection pool can use it to check what it gets back, and code that caught an
error to learn that `COMMIT` would roll back.

## Scoped Pools And Queries

Use [`Postgres.with_db_pool`](@ref) to share a bounded pool with tasks started
inside a block. Connections open on demand. When all slots are busy, the next
caller waits. The pool closes when the block ends, including on an exception.

```julia
using Postgres

const Item = @NamedTuple{id::String, name::String, size::Union{Int,Nothing}}

Postgres.with_db_pool("127.0.0.1", "postgres", "postgres", "postgres";
                      limit = 10, statement_timeout_ms = 30_000, lock_timeout_ms = 5_000) do
    Postgres.transaction() do
        Postgres.execute("CREATE TEMP TABLE items (id TEXT PRIMARY KEY, name TEXT, size INT) ON COMMIT DROP")
        Postgres.execute("INSERT INTO items VALUES (\$1, \$2, \$3)", ("a", "Alpha", 3))
        Postgres.savepoint("optional_step") do
            Postgres.execute("INSERT INTO items VALUES (\$1, \$2, \$3)", ("b", "Bravo", nothing))
        end
        Postgres.query(Item, "SELECT id, name, size FROM items WHERE id = \$1", ("a",))
    end
end
```

[`Postgres.query`](@ref) returns one typed row or `nothing` and throws for multiple
rows. [`Postgres.queryall`](@ref) returns a vector. [`Postgres.execute`](@ref)
returns the driver's result. Pass parameters as a tuple or `Vector{Any}`. Both
`nothing` and `missing` bind SQL NULL. A `Durations.Timestamp{Microsecond}`
denotes a UTC instant even when the session displays another time zone.

Each call borrows a session. Use [`Postgres.with_db_connection`](@ref) for work
that must use the same session, and [`Postgres.current_connection`](@ref) for
direct driver calls inside it. Only the borrowing task can use the scoped
connection. Start concurrent work such as [`Postgres.spawn_queryall`](@ref)
outside that block and fetch it before leaving the pool. Inside a checkout or
transaction, spawned reads run synchronously.

Scoped `Postgres.transaction()` calls join the enclosing scoped transaction.
Use [`Postgres.savepoint`](@ref) to roll back part of the work, or
[`Postgres.read_snapshot`](@ref) for consistent read-only queries.
Session settings persist across checkouts. Use a direct or session-pooled
connection, and use `SET LOCAL` for transaction-specific overrides.

On a failed connection setup or a rejected stale prepared statement, the pool
can try once on a fresh session. It never replays a statement after a lost
reply or a decoding failure. Even a `SELECT` can change data. A pinned
connection or transaction never switches sessions. After a schema migration,
[`Postgres.invalidate_schema!`](@ref) closes idle connections and retires
checked-out ones when they return.

## Streaming Results

For larger result sets, `Postgres.cursor` fetches rows in batches.

```julia
cur = Postgres.cursor(conn, "SELECT generate_series(1, 1000) AS n"; fetchsize=100)
try
    for row in cur
        @show row.n
    end
finally
    DBInterface.close!(cur)
end
```

## Batches

`DBInterface.execute` waits for the server's answer before the next statement can
be sent, so ten queries wait for the network ten times. A `Postgres.Batch` sends
its statements together, usually in one round trip. Large batches use several
round trips within one transaction. A large parameter may also require a
separate round trip to read the statement's description before sending the value.

```julia
batch = Postgres.Batch(conn)
version = Postgres.queue!(batch, "SELECT version() AS v")
numbers = Postgres.queue!(batch, raw"SELECT n FROM generate_series(1, $1::int) AS n", (3,))
only(fetch(version)).v          # sends both statements and waits for both results
[row.n for row in fetch(numbers)] # already here: [1, 2, 3]
```

`Postgres.queue!` takes the same parameters and result type as
`DBInterface.execute`. Nothing is sent until the first `fetch` or a call to
`Postgres.run!(batch)`, and `close(batch)` drops a batch that has not run. The
statements run one after another in the order they were queued, so each sees what
the ones before it wrote.

Use statements that can run in a single transaction. Keep transaction control
such as `BEGIN` and `COMMIT` outside the batch and run commands that require their
own transaction separately. A server error rolls back the batch or aborts the
enclosing transaction. Every `fetch` of a failed batch throws the same error.
The driver never retries a batch. If the connection drops before the final
reply, the outcome of a write may be unknown.

All rows are buffered in memory. Each `fetch` decodes its own result. A conversion
error affects only that result and does not undo writes. With `prepare=true` the
batch reuses the connection's statement cache. Statements that do not fit run
unnamed.

The server can hold back every reply until the last statement is done, so a
connection's `read_timeout` has to leave time for the whole batch. Streaming
`COPY FROM STDIN` or `COPY TO STDOUT` closes the connection. Use
`Postgres.copy_from` or `Postgres.copy_to` separately.

## SQL Scripts

`DBInterface.execute` runs one statement per call. `Postgres.execute_script`
runs a string of several statements, such as a migration or a schema file, in
one round trip and returns each statement's command tag.

```julia
Postgres.execute_script(conn, """
    CREATE TEMP TABLE script_demo (a int);
    ALTER TABLE script_demo ALTER COLUMN a SET NOT NULL;
    COMMENT ON TABLE script_demo IS 'one; two';
""")
# ["CREATE TABLE", "ALTER TABLE", "COMMENT"]
```

The statements run in one implicit transaction unless the script contains its
own `BEGIN`/`COMMIT`: if one fails, the earlier ones are rolled back and the
error is thrown. Scripts take no parameters and discard result rows.

## COPY

Use `Postgres.copy_from` and `Postgres.copy_to` for PostgreSQL's COPY protocol.

```julia
DBInterface.execute(conn, "CREATE TEMP TABLE copy_demo (id int, name text)")
Postgres.copy_from(conn, "COPY copy_demo (id, name) FROM STDIN", "1\talpha\n2\tbeta\n")
bytes = Postgres.copy_to(conn, "COPY copy_demo TO STDOUT")
```

## Cancellation

`Postgres.cancel_query!` sends a PostgreSQL CancelRequest for a running query on another task.

```julia
task = Threads.@spawn DBInterface.execute(conn, "SELECT pg_sleep(10)")
sleep(0.5)
Postgres.cancel_query!(conn)
```

The running query raises a `Postgres.Error` with PostgreSQL SQLSTATE `57014`.

The request carries only the backend pid and cancel key, so it also works on a
connection that an `InterruptException` closed mid-query. Its statement keeps
running on the server until it finishes or is cancelled. Call `cancel_query!`
before you use the connection again: with `reconnect=true`, the next use opens a
new session, and a later cancel goes to that session instead.

## LISTEN And NOTIFY

Use one connection to listen and another to notify.

```julia
listener = DBInterface.connect(Postgres.Connection, "host=127.0.0.1 user=postgres password=postgres dbname=postgres")
notifier = DBInterface.connect(Postgres.Connection, "host=127.0.0.1 user=postgres password=postgres dbname=postgres")

Postgres.listen!(listener, "events")
Postgres.notify!(notifier, "events", "hello")
notification = Postgres.wait_for_notification(listener; timeout=5.0)
@show notification.channel notification.payload

DBInterface.close!(notifier)
DBInterface.close!(listener)
```

## Type Translation

Postgres.jl maps common PostgreSQL types to Julia values:

- integers, floats, booleans, text, UUIDs, dates, times, timestamps, and bytea map to their natural Julia types.
- `json` and `jsonb` are returned as lazy JSON values from JSON.jl.
- `numeric` maps to `DataDecimals.DecimalValue{DataDecimals.Int256}` to preserve the value and decimal scale. Values outside its signed 256-bit coefficient range return their original text with a warning.
- `timestamp` and `timestamptz` map to `Durations.Timestamp{Dates.Microsecond}`.
- `interval` maps to `Dates.Period` or `Dates.CompoundPeriod`.
- arrays map to Julia arrays, preserving `missing` for SQL `NULL`.
- PostgreSQL range types map to `Postgres.PostgresRange{T}`.

Custom enum, composite, and range types can be registered on a connection.

```julia
DBInterface.execute(conn, "CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy')")
Postgres.register_enum!(conn, "mood"; julia_type=Symbol)

row = only(Tables.rowtable(DBInterface.execute(conn, "SELECT 'happy'::mood AS mood")))
@show row.mood
```

Registering composite and range types follows the same pattern.

Registration controls result decoding. Direct parameter binding for registered
enum, composite, and range Julia values is not supported. Bind
their PostgreSQL text representation and add an explicit SQL cast when needed.

### Session Formats

Text decoding assumes the server renders dates and timestamps in the `ISO`
`DateStyle` output format and intervals in the `postgres` `IntervalStyle`. The
driver checks the server-reported settings at connect time and issues a `SET`
for any that differ, preserving the configured date field order (`MDY`/`DMY`/
`YMD`) since it decides how ambiguous input literals like `'01/02/2020'` are
read. The alignment is re-applied on reconnect, but not if the session is
changed afterwards: running `SET DateStyle = ...` or `SET IntervalStyle = ...`
mid-session breaks decoding — intervals and unparseable dates raise errors
rather than silently returning wrong values.

Transaction-mode poolers cannot preserve session settings between logical
connections. See the [Support Policy](@ref) before using this mode.

### Precision And Bit Strings

`time`, `interval`, `timestamp`, and `timestamptz` values retain microseconds.
Timestamps use `Durations.Timestamp{Dates.Microsecond}`. `timestamptz` values
are normalized to UTC. Select a timestamp as `::text` to retain its
server-rendered timezone offset. Values outside the Unix-epoch `Int64`
microsecond range raise an error; its upper limit falls in year 294247,
before PostgreSQL's upper limit in year 294276. Read those values as text,
request `Timestamp{Second}` or `Timestamp{Millisecond}` in a typed result, or
register a custom parser.

Typed results can request another `Durations.Timestamp{P}` resolution.
Conversion must be exact and in range. Explicit `DateTime` fields truncate to
milliseconds. Timestamp parameters carry an explicit UTC marker, including in non-UTC sessions. Parameters finer than a
microsecond raise `InexactError` rather than letting PostgreSQL round.

Typed numeric fields can use `DataDecimals.Decimal{P,S}` or
`DataDecimals.DecimalValue{T}`. Conversion preserves the exact value or throws;
it does not round to the target scale. Both decimal types support scalar and
array parameters. Explicit decimal fields always throw if conversion cannot be exact.

For untyped numeric results, `numeric_overflow=:warn` (the default) returns
values that cannot fit `DecimalValue{Int256}` as their original text and emits a
warning. The fallback preserves every digit and trailing zero. It also applies
to numeric array elements, range bounds, and the special values `NaN`, `Infinity`,
and `-Infinity`. Such results can therefore contain decimals and strings.

Use `numeric_overflow=:error` to reject these values. Set it on
`ConnectionParams`, `Connection`, `DBInterface.connect`, or `ConnectionPool`.
For a DSN, use `numeric_overflow=error`. To read large values without a warning,
select them as SQL `text` or register a custom numeric parser.

```julia
params = Postgres.ConnectionParams(host="localhost", dbname="postgres",
                                   numeric_overflow=:error)
```

```julia
using Dates, Durations, DataDecimals

struct Measurement
    recorded_at::Durations.Timestamp{Microsecond}
    value::DataDecimals.Decimal64{4}
end

measurement = DBInterface.execute(conn,
    "SELECT '2024-01-02 03:04:05.123456'::timestamp AS recorded_at, 12.3400::numeric AS value",
    (), Measurement)
```

`boolean` and `bit(1)` map to `Bool`. Read wider `bit(n)` values as `::text`;
decoding them as `Bool` raises `Postgres.PostgresInterfaceError`.

### Values Without A Julia Representation

A few PostgreSQL values have no faithful Julia equivalent and raise
`Postgres.PostgresInterfaceError` when decoded rather than silently returning
a wrong value: `infinity`/`-infinity` dates and timestamps, dates in the BC
era, and `numeric` `NaN`/`infinity`. `"char"` columns (the 1-byte internal
catalog type) decode to `Char`, including the zero byte (`'\0'`) and high-bit
bytes; note that a `'\0'` read from such a column cannot be bound back as a
text parameter, because PostgreSQL rejects NUL bytes in text — write it with
an explicit cast such as `0::"char"` instead.
