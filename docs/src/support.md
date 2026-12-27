# Support Policy

Postgres.jl supports Julia 1.10 and later. CI tests PostgreSQL 14 through 18
on TCP connections. Unix-domain sockets are not
supported. Database and certificate integration tests run on Linux with Docker
and OpenSSL. The Windows and macOS CI jobs run the parser and API checks;
they also run database tests when a Linux Docker daemon is available.

## TLS

`sslmode=verify-full` verifies the certificate chain and server name. Use a DNS
name as `host`, or set `sslservername` to the DNS name when dialing a resolved
address.

Client certificates require both `sslcert` and `sslkey`. TLS connections
negotiate TLS 1.2 or TLS 1.3, with or without a client certificate.

`connect_timeout` bounds each connection attempt as a whole, as in libpq: the
TCP connection, GSS or TLS negotiation, authentication, and session setup
share one deadline. A host name that resolves to several addresses is dialed
within that one deadline. An attempt that runs out of time throws
`Postgres.Error` with "timeout expired". The timeout also applies to
reconnects and to `cancel_query!`. It does not bound query execution; use
`statement_timeout` for that on a direct or session-pooled connection.

The server enforces `statement_timeout`, so a network outage can leave the
client waiting for a reply. Set `read_timeout` in whole seconds to bound each
wait for more reply data. The default, zero and negative values allow unlimited
waits. Each chunk of data starts a fresh budget for the next read. With TLS or
GSSAPI, a complete encrypted record must arrive before the driver can read its
contents. Sending is unbounded and `wait_for_notification` has its own `timeout`.

If a read times out, the driver closes the connection and raises
`Postgres.Error` with code `08006` (connection failure). A server error already
received takes precedence. The server may have committed a write even if the
reply never arrived. Check its outcome before retrying. With `reconnect=true`,
the next operation can open a new session. The driver never replays the failed
statement.

Keep a manual transaction or streaming cursor on the task that created it.
Do not run unrelated operations on that connection until the scope ends. Use
`ConnectionPool` to give concurrent tasks separate connections.

## GSSAPI (Kerberos)

GSSAPI authentication and `gssencmode` encryption use the operating system's
Kerberos library, loaded at runtime: MIT `libgssapi_krb5.so.2` on Linux and
the `GSS.framework` on macOS. Nothing is bundled, so the system `krb5.conf`,
ticket cache (`kinit`, `klist`), and keytabs apply as they do for libpq. On
Windows the same path works with MIT Kerberos for Windows installed; native
SSPI is not supported yet. A missing library is reported at connect time
only when GSSAPI is actually needed.

`gssencmode` defaults to `disable`. libpq defaults to `prefer`, which
silently replaces TLS with GSS encryption for anyone holding a ticket; set
`prefer` or `require` explicitly. Encryption needs PostgreSQL 12 or later.
Under `prefer`, a GSS attempt the server accepted but that then fails is
retried once without GSS, as libpq does. GSS encryption is only attempted
when a ticket can be acquired; `require` without one fails before dialing.

The service principal is `krbsrvname@host` (default `postgres@host`), so
`host` must be the server's Kerberos host name rather than an IP address.
`gssdelegation` needs a forwardable ticket (`kinit -f`) and a PostgreSQL 16+
server with `gss_accept_delegation = on`. Kerberos traffic to the KDC runs
inside the library call and is not bounded by `connect_timeout`.

Server errors received before the encryption handshake completes (the
`E` answer to `SSLRequest` or `GSSENCRequest`) are reported without the
server's text, as libpq does since CVE-2024-10977.

CI exercises the protocol paths against a scripted mechanism and server on
every platform; there is no KDC in CI, so a full Kerberos round trip is not
tested automatically.

## Transaction Poolers

Connection-form `DBInterface.execute(conn, sql, params)` is safe through a
transaction-mode PgBouncer endpoint. Postgres.jl sends each unnamed extended
query as one dependent protocol segment. Named prepared statements, from
`DBInterface.prepare` or `DBInterface.execute(...; prepare=true)`, require
PgBouncer prepared-statement tracking, such as `max_prepared_statements > 0`.

A transaction pooler does not preserve session state between logical clients.
Do not use connection-level `statement_timeout`, `set_statement_timeout!`,
`LISTEN`, temporary tables, session advisory locks, or arbitrary `SET` state in
transaction mode. Configure PostgreSQL or the pooler defaults with
`DateStyle=ISO` and `IntervalStyle=postgres`; Postgres.jl needs these text
formats for correct decoding. Use direct connections or session pooling when
the application needs session state.

PgBouncer 1.20 and later accept the `options` startup keyword but reject
parameters inside it that they do not track. `search_path` is tracked by
default only when the server reports it, which PostgreSQL 18 does; for older
servers add it to PgBouncer's `track_extra_parameters`.

`set_statement_timeout!` is rejected while a transaction is open. This keeps
the durable reconnect setting consistent with PostgreSQL's transactional `SET`
semantics.

## Types

Built-in scalar types, byte arrays, and one-dimensional PostgreSQL arrays can
be bound as parameters. Custom enum, composite, and range registration is a
result-decoding feature. Bind a text representation with an explicit SQL
cast when writing those custom values. Multidimensional Julia arrays are not a
supported parameter form.

`time`, `interval`, `timestamp`, and `timestamptz` decoding retains PostgreSQL's
microsecond precision. Timestamps use `Durations.Timestamp{Dates.Microsecond}`.
`timestamptz` is returned in UTC without retaining the original timezone.
PostgreSQL timestamps beyond this type's upper limit in year 294247 raise an
error. Read those values as text, request a wider-range Timestamp resolution in
a typed result, or use a custom parser. Explicit typed `DateTime` fields
truncate to milliseconds. Timestamp parameters with submicrosecond precision raise an error.

`numeric` uses `DataDecimals.DecimalValue{DataDecimals.Int256}`. Values that
cannot fit exactly, including `NaN` and infinities, return their original text
with a warning. Set `numeric_overflow=:error` to throw instead. This policy also
applies to numeric array elements and range bounds. Explicitly typed decimal
results always require an exact conversion; excess precision raises an error.

`boolean` and `bit(1)` decode to `Bool`. Wider `bit(n)` values cannot be
represented as a Boolean and raise an error. Select them as text, for example
`SELECT flags::text FROM my_table`.

## Native Compilation

Julia 1.12 and 1.13 require JuliaC `--trim=unsafe-warn` for the driver workload.
The verifier reports calls in Base64 (SCRAM authentication) and
`Dates.CompoundPeriod` (interval decoding). Scoped pools also reach dynamic
dispatch in Julia's `ScopedValues` storage on those versions. Use ordinary
Julia for scoped pools there. The native test includes scoped execution from
Julia 1.14.0-beta2 onward.
CI compiles a workload of connections, prepared statements, transactions,
parameters, and typed reads, and runs it against PostgreSQL with trust
authentication. Typed reads into general unions, and reads with a custom driver
style, use runtime dispatch.
