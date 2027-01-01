module API

using UUIDs, Dates, Reseau, SASLAuth, MD5, Parsers, StructUtils, JSON, Random
import ..PostgresInterfaceError, ..SSLMODES, ..GSSENCMODES

import Durations, DataDecimals

export PostgresStyle, AbstractPostgresStyle, query_logging_enabled, query_logger, notice_callback, notification_callback, Error, Notification, PostgresRange, cancel_request

const SKIP_BUFFER_SIZE = 8192

"""
    Postgres.Error <: Exception

A PostgreSQL server error (an `ErrorResponse` message). Carries the fields the
server reported: `severity` (non-localized when the server supplies it, so it
can be compared against `"FATAL"`, `"ERROR"`, ... regardless of the server's
`lc_messages`), `code` (the SQLSTATE, e.g. `"23505"`), `message`,
and optional context such as `detail`, `hint`, `position`, `schema`, `table`,
`column`, and `constraint`. A small number of protocol-level failures detected
client-side (unsupported authentication methods, protocol desync) also use
this type, with an empty `code`. A server that stays silent for longer than
the connection's `read_timeout` is reported as `"FATAL"` with code `"08006"`
(connection failure). Other client-side failures throw
`Postgres.PostgresInterfaceError`.
"""
struct Error <: Exception
    severity::String
    code::String
    message::String
    detail::Union{String, Nothing}
    hint::Union{String, Nothing}
    position::Union{String, Nothing}
    internal_position::Union{String, Nothing}
    internal_query::Union{String, Nothing}
    where::Union{String, Nothing}
    schema::Union{String, Nothing}
    table::Union{String, Nothing}
    column::Union{String, Nothing}
    datatype::Union{String, Nothing}
    constraint::Union{String, Nothing}
    file::Union{String, Nothing}
    line::Union{String, Nothing}
    routine::Union{String, Nothing}
end

"""
    Postgres.Notification

An asynchronous `NOTIFY` message received from the server, with the notifying
backend's `pid`, the `channel` name, and the `payload` string (empty when the
notification had no payload). See `Postgres.listen!` and
`Postgres.wait_for_notification`.
"""
struct Notification
    pid::Int32
    channel::String
    payload::String
end

Error(message::String) = Error("ERROR", "", message, nothing, nothing, nothing, nothing, nothing, nothing, nothing, nothing, nothing, nothing, nothing, nothing, nothing, nothing)

function Base.showerror(io::IO, e::Error)
    println(io, "Postgres.Error:")
    println(io, "  Severity: $(e.severity)")
    println(io, "  Code: $(e.code)")
    println(io, "  Message: $(e.message)")
    !isnothing(e.detail) && println(io, "  Detail: $(e.detail)")
    !isnothing(e.hint) && println(io, "  Hint: $(e.hint)")
    !isnothing(e.position) && println(io, "  Position: $(e.position)")
    !isnothing(e.where) && println(io, "  Where: $(e.where)")
    !isnothing(e.schema) && println(io, "  Schema: $(e.schema)")
    !isnothing(e.table) && println(io, "  Table: $(e.table)")
    !isnothing(e.column) && println(io, "  Column: $(e.column)")
    return
end

# Read a NUL-terminated string from `buf` starting at `pos`, bounded by the
# buffer's actual length: `read` returns a short buffer at EOF, and a hostile
# or failing server can send an unterminated or truncated field, so an
# unbounded scan (plain `unsafe_string(pointer(buf, pos))`) would read past
# the allocation. Returns (string, next_pos).
function cstring_at(buf::Vector{UInt8}, pos::Int)
    n = length(buf)
    pos > n && return "", n + 1
    stop = findnext(isequal(UInt8(0)), buf, pos)
    if stop === nothing
        return GC.@preserve(buf, unsafe_string(pointer(buf, pos), n - pos + 1)), n + 1
    end
    return GC.@preserve(buf, unsafe_string(pointer(buf, pos), stop - pos)), stop + 1
end

function errorResponse(len, socket, debug)
    buf = readbody(socket, len)
    # parse error fields
    i = 1
    severity = ""
    # 'V' is the non-localized severity (PostgreSQL 9.6+); 'S' is translated
    # per the server's lc_messages, so it can't be compared against literals
    severity_nonlocalized = ""
    code = ""
    message = ""
    detail = nothing
    hint = nothing
    position = nothing
    internal_position = nothing
    internal_query = nothing
    where = nothing
    schema = nothing
    table = nothing
    column = nothing
    datatype = nothing
    constraint = nothing
    file = nothing
    line = nothing
    routine = nothing
    while i <= length(buf)
        ccode = Char(buf[i])
        # the field list is terminated by a zero byte
        ccode == '\0' && break
        i += 1
        val, i = cstring_at(buf, i)
        if ccode == 'S'
            severity = val
        elseif ccode == 'V'
            severity_nonlocalized = val
        elseif ccode == 'C'
            code = val
        elseif ccode == 'M'
            message = val
        elseif ccode == 'D'
            detail = val
        elseif ccode == 'H'
            hint = val
        elseif ccode == 'P'
            position = val
        elseif ccode == 'p'
            internal_position = val
        elseif ccode == 'q'
            internal_query = val
        elseif ccode == 'W'
            where = val
        elseif ccode == 's'
            schema = val
        elseif ccode == 't'
            table = val
        elseif ccode == 'c'
            column = val
        elseif ccode == 'd'
            datatype = val
        elseif ccode == 'n'
            constraint = val
        elseif ccode == 'F'
            file = val
        elseif ccode == 'L'
            line = val
        elseif ccode == 'R'
            routine = val
        end
    end
    # prefer the non-localized severity so callers can compare it to "FATAL"
    # and friends regardless of the server's locale
    isempty(severity_nonlocalized) || (severity = severity_nonlocalized)
    err = Error(severity, code, message, detail, hint, position, internal_position, internal_query, where, schema, table, column, datatype, constraint, file, line, routine)
    debug && @error err
    return err
end

function noticeResponse(len, socket)
    buf = readbody(socket, len)
    i = 1
    notice = Dict{String, String}()
    while i <= length(buf)
        ccode = Char(buf[i])
        ccode == '\0' && break
        i += 1
        val, i = cstring_at(buf, i)
        notice[string(ccode)] = val
    end
    return notice
end

function notificationResponse(len, socket)
    # the body is at least the 4-byte pid; a shorter one would make the
    # channel/payload read consume the next message
    len < 4 && throw(Error("truncated NotificationResponse from server"))
    pid = ntoh(read(socket, Int32))
    buf = readbody(socket, len - 4)
    i = 1
    channel = ""
    payload = ""
    if !isempty(buf)
        channel, i = cstring_at(buf, i)
        i <= length(buf) && ((payload, i) = cstring_at(buf, i))
    end
    return Notification(pid, channel, payload)
end

function parameterStatus!(parameters::Dict{String, String}, len, socket)
    buf = readbody(socket, len)
    first_nul = findfirst(isequal(UInt8(0)), buf)
    first_nul === nothing && close_and_throw(socket, Error("invalid ParameterStatus message from server"))
    second_nul = findnext(isequal(UInt8(0)), buf, first_nul + 1)
    (second_nul === length(buf) && first_nul > 1) ||
        close_and_throw(socket, Error("invalid ParameterStatus message from server"))
    key = GC.@preserve buf unsafe_string(pointer(buf), first_nul - 1)
    value_start = first_nul + 1
    value = GC.@preserve buf unsafe_string(pointer(buf, value_start), second_nul - value_start)
    parameters[key] = value
    return nothing
end

include("types.jl")
include("gss.jl")

include("buffered.jl")


struct Params
    params::Vector{Union{String, Missing}}
end

# Bind carries its parameter count in 16 bits, which PostgreSQL reads unsigned;
# libpq's limit (PQ_QUERY_PARAM_MAX_LIMIT) is the same.
const MAX_BIND_PARAMS = 65535

@noinline _too_many_params(n) = throw(PostgresInterfaceError(
    "a statement can bind at most $MAX_BIND_PARAMS parameters, but $n were given"))

function bind_param_count(n::Integer)
    n <= MAX_BIND_PARAMS || _too_many_params(n)
    return UInt16(n)
end

msgsizeof(x::String) = sizeof(x) + 1
msgsizeof(x::AbstractVector{UInt8}) = length(x)
msgsizeof(x) = sizeof(x)
msgsizeof(x::Tuple{String, String}) = sizeof(x[1]) + 1 + sizeof(x[2]) + 1
msgsizeof(x::Params) = sum(4 + (ismissing(p) ? 0 : sizeof(p)) for p in x.params; init=0)

_msgsizeof_parts(::Tuple{}) = 0
_msgsizeof_parts(parts::Tuple) = msgsizeof(first(parts)) + _msgsizeof_parts(Base.tail(parts))

writepart(io, x) = write(io, x)
function writepart(io, x::String)
    occursin('\0', x) && throw(PostgresInterfaceError("PostgreSQL protocol strings cannot contain a NUL byte"))
    write(io, x)
    write(io, UInt8(0))
end
writepart(io, x::Integer) = write(io, hton(x))
function writepart(io, x::Tuple{String, String})
    (occursin('\0', x[1]) || occursin('\0', x[2])) &&
        throw(PostgresInterfaceError("PostgreSQL startup parameters cannot contain a NUL byte"))
    write(io, x[1])
    write(io, UInt8(0))
    write(io, x[2])
    write(io, UInt8(0))
end
writepart(io, x::UInt8) = write(io, x)
function writepart(io, x::Params)
    for p in x.params
        if ismissing(p)
            writepart(io, Int32(-1))
        else
            writepart(io, Int32(sizeof(p)))
            write(io, p) # p must be String, but we only want to write bytes, not the null terminator
        end
    end
end

_writeparts(io, ::Tuple{}) = nothing
function _writeparts(io, parts::Tuple)
    writepart(io, first(parts))
    _writeparts(io, Base.tail(parts))
    return nothing
end

function _write_message_to_buffer(buf::IOBuffer, debug::Bool, msg::Tuple)
    code = first(msg)::Char
    parts = Base.tail(msg)
    debug && @info "sending message: $code" parts
    len = Int32(4 + _msgsizeof_parts(parts))
    code != '\0' && write(buf, UInt8(code))
    write(buf, hton(len))
    _writeparts(buf, parts)
    return nothing
end

function _writemessage_parts(socket, debug::Bool, code::Char, parts::Tuple)::Nothing
    debug && @info "sending message: $code" parts
    len = Int32(4 + _msgsizeof_parts(parts))
    buf = IOBuffer(Vector{UInt8}(undef, len + 1); write=true)
    code != '\0' && write(buf, UInt8(code))
    write(buf, hton(len))
    _writeparts(buf, parts)
    write(socket, take!(buf))
    flush(socket)
    return nothing
end

writemessage(socket, debug::Bool, code::Char) = _writemessage_parts(socket, debug, code, ())
writemessage(socket, debug::Bool, code::Char, part1) = _writemessage_parts(socket, debug, code, (part1,))
writemessage(socket, debug::Bool, code::Char, part1, part2) = _writemessage_parts(socket, debug, code, (part1, part2))
writemessage(socket, debug::Bool, code::Char, part1, part2, part3) = _writemessage_parts(socket, debug, code, (part1, part2, part3))
writemessage(socket, debug::Bool, code::Char, parts...) = _writemessage_parts(socket, debug, code, parts)

function _write_startup_param(buf::IOBuffer, key::String, value::String)::Nothing
    writepart(buf, (key, value))
    return nothing
end

function writestartupmessage(
    socket,
    debug::Bool,
    user::String,
    dbname::String,
    application_name::Union{Nothing, String},
    options::String,
)::Nothing
    # statement_timeout is applied with a SET after connect rather than through
    # the startup `options` parameter: poolers (pgbouncer) reject unknown
    # startup options outright, so sending it here fails the whole connection.
    # A caller-supplied `options` value is different: it is passed through as
    # given, like libpq does, and an empty value is not sent at all.
    send_options = !isempty(options)
    len = 8 + msgsizeof(("user", user)) + msgsizeof(("database", dbname)) +
          msgsizeof(("client_encoding", "UTF8")) + 1
    application_name !== nothing && (len += msgsizeof(("application_name", application_name)))
    send_options && (len += msgsizeof(("options", options)))
    debug && @info "sending startup message"
    buf = IOBuffer(Vector{UInt8}(undef, len); write=true)
    write(buf, hton(Int32(len)))
    write(buf, hton(Int32(196608)))
    _write_startup_param(buf, "user", user)
    _write_startup_param(buf, "database", dbname)
    _write_startup_param(buf, "client_encoding", "UTF8")
    application_name !== nothing && _write_startup_param(buf, "application_name", application_name)
    send_options && _write_startup_param(buf, "options", options)
    write(buf, UInt8(0))
    write(socket, take!(buf))
    flush(socket)
    return nothing
end

# A BEGIN that start_transaction held back, to travel with the transaction's
# first statement. It is in flight from just before the write until its command
# tag arrives: an interrupt in between leaves it unknown whether the server has
# an open transaction, so the connection must not be used again.
@enum BeginState::UInt8 BEGIN_NONE BEGIN_PENDING BEGIN_IN_FLIGHT BEGIN_FAILED

mutable struct DeferredBegin
    state::BeginState
    sql::String
end
DeferredBegin() = DeferredBegin(BEGIN_NONE, "")

# Write an encoded segment that ends in its only Sync, behind the pending BEGIN
# if there is one. After an error the server discards messages until Sync, so a
# BEGIN that fails takes the statement behind it along. With a Sync (or a simple
# Query) of its own, that statement would run and commit by itself.
#
# Converting a parameter or logging a message can run user code that uses the
# connection, and so sends the BEGIN or ends the transaction. Decide here, when
# the segment is complete and nothing else can run before the write. This is why
# BEGIN is not in the debug log here; start_transaction logs it.
function write_segment(socket, segment::Vector{UInt8}, deferred::DeferredBegin)
    if deferred.state == BEGIN_IN_FLIGHT
        # interrupted, with the error hidden by that user code
        abort(socket)
        throw(PostgresInterfaceError("postgres connection has been closed or disconnected"))
    end
    deferred.state == BEGIN_FAILED &&
        throw(PostgresInterfaceError("the transaction's BEGIN failed, so no statement can run in it; roll it back first"))
    if deferred.state == BEGIN_PENDING
        buf = IOBuffer()
        _write_messages_to_buffer(buf, false, (('P', "", deferred.sql, Int16(0)),
            ('B', "", "", Int16(0), Int16(0), Int16(0)), ('E', "", Int32(0))))
        write(buf, segment)
        segment = take!(buf)
        socket.ready_status = 0 # only a new ReadyForQuery permits reuse
        deferred.state = BEGIN_IN_FLIGHT
    end
    write_all(socket, segment)
    return
end

# Read the replies to a BEGIN sent by write_segment, which come before those of
# its statement. If the server refused it, no transaction is open and nothing
# behind it ran; the caller must refuse the rest of the transaction.
function read_begin!(style::AbstractPostgresStyle, socket, debug::Bool, server_parameters, deferred::DeferredBegin)
    deferred.state == BEGIN_IN_FLIGHT || return
    try
        read_empty(style, socket, debug, '1', "invalid ParseComplete length from server", server_parameters)
        read_empty(style, socket, debug, '2', "invalid BindComplete length from server", server_parameters)
        _, len = read_expected(style, socket, debug, 'C'; server_parameters)
        tag = commandComplete(len, socket)
        tag == "BEGIN" || throw(Error("expected BEGIN but PostgreSQL completed $tag"))
        deferred.state = BEGIN_NONE
    catch
        # Only an error drained to ReadyForQuery, outside a transaction, leaves
        # a connection in a known state.
        if isopen(socket) && socket.ready_status == UInt8('I')
            deferred.state = BEGIN_FAILED
        else
            close(socket)
        end
        rethrow()
    end
    return
end

# Send the pending BEGIN by itself, for operations that cannot carry it.
function send_begin!(style::AbstractPostgresStyle, socket, debug::Bool, server_parameters, deferred::DeferredBegin)
    try
        writemessages(socket, debug, ('S',); deferred)
        read_begin!(style, socket, debug, server_parameters, deferred)
        _, len = read_expected(style, socket, debug, 'Z'; server_parameters)
        status = read_ready_status(socket, len)
        status == UInt8('T') || throw(Error("unexpected transaction status after BEGIN"))
    catch
        deferred.state == BEGIN_FAILED || close(socket)
        rethrow()
    end
    return
end

_write_messages_to_buffer(buf, debug, ::Tuple{}) = nothing
function _write_messages_to_buffer(buf, debug, msgs::Tuple)
    _write_message_to_buffer(buf, debug, first(msgs))
    _write_messages_to_buffer(buf, debug, Base.tail(msgs))
    return nothing
end

function writemessages(socket, debug::Bool, msgs::Vararg{Tuple, N}; close_name=nothing,
                       deferred::Union{Nothing, DeferredBegin}=nothing) where {N}
    buf = IOBuffer()
    close_name === nothing || _write_message_to_buffer(buf, debug, ('C', UInt8('S'), close_name))
    _write_messages_to_buffer(buf, debug, msgs)
    if deferred === nothing
        write_all(socket, take!(buf))
    else
        write_segment(socket, take!(buf), deferred)
    end
    return
end

function write_all(socket, messages::Vector{UInt8})
    try
        write(socket, messages)
        flush(socket)
    catch
        # A partial segment cannot be resumed or safely retried.
        close(socket)
        rethrow()
    end
    return
end

_sum_codes(::Tuple{}) = 0
_sum_codes(codes::Tuple) = UInt8(first(codes)) + _sum_codes(Base.tail(codes))

_contains_code(::UInt8, ::Tuple{}) = false
function _contains_code(mt::UInt8, codes::Tuple)
    return mt == UInt8(first(codes)) || _contains_code(mt, Base.tail(codes))
end

function skipbytes!(io::IO, n::Integer)
    remaining = Int(n)
    remaining <= 0 && return nothing
    buf = Vector{UInt8}(undef, min(SKIP_BUFFER_SIZE, remaining))
    while remaining > 0
        nb = min(length(buf), remaining)
        nr = readbytes!(io, buf, nb)
        nr == nb || throw(EOFError())
        remaining -= nr
    end
    return nothing
end

# PostgreSQL's own protocol maximum (PQ_LARGE_MESSAGE_LIMIT): no valid message
# body exceeds 1 GiB. The length is server-supplied and the transport allocates
# it up front, so bound it here — the single point every message passes through
# — rather than letting a bogus header commit gigabytes. This is reachable
# before authentication (an ErrorResponse to the SSLRequest), so it must not
# depend on a trusted peer.
const MAX_MESSAGE_LEN = Int32(1) << 30
# Authentication and startup messages are small. A separate bound prevents an
# unauthenticated peer from forcing a process-sized allocation before the
# connection is established.
const MAX_PREAUTH_MESSAGE_LEN = Int32(1) << 20

# A bogus length means the stream is desynchronized, so the socket must be
# closed before throwing — callers such as readprepared treat a surviving
# `Error` as "the stream is clean, at ReadyForQuery" and would otherwise keep
# using a connection whose position is unknowable.
@noinline function _bad_message_length(socket, len)
    close(socket)
    throw(Error("invalid message length $len from server; connection protocol state is corrupted"))
end

# A message body must arrive whole. `read(socket, n)` returns short when the
# peer closes mid-message (the Base contract), which would let a truncated
# message parse as a valid one. The stream position is then unknowable, so the
# socket is closed before throwing.
function readbody(socket, len::Integer)
    buf = read(socket, len)
    length(buf) == len ||
        close_and_throw(socket, Error("truncated message from server ($(length(buf)) of $len body bytes); connection closed"))
    return buf
end

function readheader(socket, debug=false, max_message_len::Int32=MAX_MESSAGE_LEN)
    mt = read(socket, UInt8)
    len = ntoh(read(socket, Int32)) - 4
    debug && @info "readheader: $(Char(mt)), $len"
    (len < 0 || len > max_message_len) && _bad_message_length(socket, len)
    return mt, len
end

function close_and_throw_error_response(socket, len, debug)
    err = errorResponse(len, socket, debug)
    close(socket)
    throw(err)
end

function close_and_throw(socket, err)
    close(socket)
    throw(err)
end

# Read and discard messages through ReadyForQuery so a connection whose result
# stream was abandoned mid-way stays usable. Must be called at a message
# boundary. If the connection fails while draining, close it: the stream
# position is unknowable and the socket must never be reused.
function drain_to_ready!(socket, debug)
    try
        while true
            mt, len = readheader(socket, debug)
            skipbytes!(socket, len)
            mt == UInt8('Z') && break
        end
    catch
        close(socket)
    end
    return
end

# A notice or notification can come before any reply: a NOTIFY sent while the
# connection was idle is read by its next command.
function dispatch_async!(style::AbstractPostgresStyle, socket, mt::UInt8, len)
    if mt == UInt8('N')
        notice_callback(style, noticeResponse(len, socket))
    else
        notification_callback(style, notificationResponse(len, socket))
    end
    return
end

# Read the next message header, expecting one of `expected`. Parameter status
# messages are recorded or skipped; notices and notifications go to the style's
# callbacks. An ErrorResponse is read fully, the stream drained through
# ReadyForQuery (the connection stays usable), and thrown as a Postgres.Error.
# Any other message type means the stream is desynchronized: close the
# connection and throw.
function read_expected(style::AbstractPostgresStyle, socket, debug, expected::Char...;
                       server_parameters::Union{Nothing, Dict{String, String}}=nothing)
    server_error = nothing
    try
        while true
            mt, len = readheader(socket, debug)
            if server_error === nothing && any(c -> mt == UInt8(c), expected)
                return mt, len
            elseif mt == UInt8('E')
                err = errorResponse(len, socket, debug)
                server_error === nothing && (server_error = err)
            elseif server_error !== nothing && mt == UInt8('Z')
                read_ready_status(socket, len)
                break
            elseif mt == UInt8('S')
                server_parameters === nothing ? skipbytes!(socket, len) :
                    parameterStatus!(server_parameters, len, socket)
            elseif mt == UInt8('N') || mt == UInt8('A')
                dispatch_async!(style, socket, mt, len)
            else
                throw(Error("unexpected message type '$(Char(mt))' from server; connection protocol state is corrupted"))
            end
        end
    catch
        # A callback or message decoder can itself throw a Postgres.Error.
        # Only a server error drained to ReadyForQuery allows reuse.
        close(socket)
        server_error === nothing || throw(server_error)
        rethrow()
    end
    throw(server_error)
end

function expect_auth_message(socket, debug, mt, len)
    mt == UInt8('R') && return
    mt == UInt8('E') && close_and_throw_error_response(socket, len, debug)
    close_and_throw(socket, Error("unexpected message type: $(Char(mt))"))
end

# wait for code, then ready
function waitfor(style::AbstractPostgresStyle, socket, debug::Bool, codes::Vararg{Char, N};
                 max_message_len::Int32=MAX_MESSAGE_LEN,
                 server_parameters::Union{Nothing, Dict{String, String}}=nothing) where {N}
    error = false
    error_msg = nothing
    found = _sum_codes(codes)
    pid = skey = Int32(0)
    server_params = Dict{String, String}()
    debug && @info "waitfor: $codes"
    try
        while true
            mt, len = readheader(socket, debug, max_message_len)
            if mt == UInt8('E')
                # error
                error = true
                error_msg = errorResponse(len, socket, debug)
            elseif error && mt == UInt8('Z')
                # error followed by ready
                skipbytes!(socket, len)
                break
            elseif mt == UInt8('S')
                # ParameterStatus is part of the connection's public state.
                # During startup, collect it in the return value. During later
                # waits, update the connection-owned dictionary supplied by
                # the caller.
                target = server_parameters === nothing ? server_params : server_parameters
                parameterStatus!(target, len, socket)
            elseif _contains_code(mt, codes)
                # found
                found -= mt
                if mt == UInt8('K')
                    pid = ntoh(read(socket, Int32))
                    skey = ntoh(read(socket, Int32))
                else
                    # read off message
                    skipbytes!(socket, len)
                end
                found == 0 && break
            elseif mt == UInt8('N') || mt == UInt8('A')
                dispatch_async!(style, socket, mt, len)
            else
                # any other message: discard the body, or it is read as the
                # next header and the stream desynchronizes
                skipbytes!(socket, len)
            end
        end
    catch
        # the connection failed mid-response: the stream position is
        # unknowable, so the socket must never be reused
        close(socket)
        # if the server sent an ErrorResponse before the connection died
        # (e.g. the backend was terminated), surface it over the raw IO error
        error_msg === nothing || throw(error_msg)
        rethrow()
    end
    error_msg === nothing && error && throw(Error("unexpected error response"))
    error && throw(error_msg)
    return pid, skey, server_params
end

# password material must never reach the debug log: password-bearing messages
# are written with debug=false and a redacted line is logged instead
function write_password_message(socket, debug::Bool, password::String)
    debug && @info "sending message: p, (password redacted)"
    writemessage(socket, false, 'p', password)
    return
end

function authRequest(debug, len, socket, user, password, host::String, krbsrvname::String, gssdelegation::Bool, style::AbstractPostgresStyle, client::Union{Nothing, SASLAuth.SCRAMSHA256Client}=nothing)
    auth_code = ntoh(read(socket, Int32))
    debug && @info "auth code: $auth_code"
    if auth_code == 0
        # authentication ok
        return socket
    elseif auth_code == 2
        # kerberos v5
        close(socket)
        throw(Error("kerberos v5 authentication not supported"))
    elseif auth_code == 3
        # send cleartext password message
        write_password_message(socket, debug, password)
        mt, len = readheader(socket, debug, MAX_PREAUTH_MESSAGE_LEN)
        if mt == UInt8('E')
            # error
            close_and_throw_error_response(socket, len, debug)
        elseif mt == UInt8('R')
            auth_code = ntoh(read(socket, Int32))
            if auth_code == 0
                # authentication ok
                return socket
            else
                close_and_throw(socket, Error("cleartext password authentication failed: $auth_code"))
            end
        else
            close_and_throw(socket, Error("unexpected message type: $(Char(mt))"))
        end
    elseif auth_code == 5
        # md5 salt
        salt = read(socket, 4)
        debug && @info "md5 salt: $(bytes2hex(salt))"
        # concat('md5', md5(concat(md5(concat(password, username)), random-salt)))
        # Calculate the MD5 password
        pass = string("md5", bytes2hex(md5(vcat(Vector{UInt8}(bytes2hex(md5(string(password, user)))), salt))))
        # Send password message
        write_password_message(socket, debug, pass)
        mt, len = readheader(socket, debug, MAX_PREAUTH_MESSAGE_LEN)
        if mt == UInt8('E')
            # error
            close_and_throw_error_response(socket, len, debug)
        elseif mt == UInt8('R')
            auth_code = ntoh(read(socket, Int32))
            if auth_code == 0
                # authentication ok
                return socket
            else
                close_and_throw(socket, Error("MD5 password authentication failed: $auth_code"))
            end
        else
            close_and_throw(socket, Error("unexpected message type: $(Char(mt))"))
        end
    elseif auth_code == 7 || auth_code == 9
        # GSSAPI, or SSPI served by the GSSAPI library as a Unix libpq does
        gss_authenticate!(socket, style, host, krbsrvname, gssdelegation, debug)
        return socket
    elseif auth_code == 8
        # a GSSAPI continuation is only valid inside gss_authenticate!
        close_and_throw(socket, Error("unexpected GSSAPI continuation message"))
    elseif auth_code == 10
        # SASL Authentication Required
        data = String(read(socket, len - 4))
        mechanisms = split(data, '\0'; keepempty=false)

        if "SCRAM-SHA-256" ∉ mechanisms
            close_and_throw(socket, Error("no supported SASL mechanisms"))
        end
        client = SASLAuth.SCRAMSHA256Client(user, password)
        msg, _ = SASLAuth.step!(client, nothing)
        bytes = Vector{UInt8}(msg)
        # SASL messages carry the client nonce and (in the client-final message)
        # the client proof, from which the password is brute-forcible offline:
        # write them with debug=false and log a redacted line instead
        debug && @info "sending message: p, (SASL initial response redacted)"
        writemessage(socket, false, 'p', "SCRAM-SHA-256", Int32(length(bytes)), bytes)
        mt, len = readheader(socket, debug, MAX_PREAUTH_MESSAGE_LEN)
        expect_auth_message(socket, debug, mt, len)
        return authRequest(debug, len, socket, user, password, host, krbsrvname, gssdelegation, style, client)
    elseif auth_code == 11
        # SASL Challenge
        challenge = String(read(socket, len - 4))
        msg, _ = SASLAuth.step!(client, challenge)
        debug && @info "sending message: p, (SASL response redacted)"
        writemessage(socket, false, 'p', Vector{UInt8}(msg))
        mt, len = readheader(socket, debug, MAX_PREAUTH_MESSAGE_LEN)
        expect_auth_message(socket, debug, mt, len)
        return authRequest(debug, len, socket, user, password, host, krbsrvname, gssdelegation, style, client)
    elseif auth_code == 12
        # SASL Final Message
        final_msg = String(read(socket, len - 4))
        _, done = SASLAuth.step!(client, final_msg)
        done || close_and_throw(socket, Error("SASL authentication did not complete"))
        mt, len = readheader(socket, debug, MAX_PREAUTH_MESSAGE_LEN)
        expect_auth_message(socket, debug, mt, len)
        auth_code = ntoh(read(socket, Int32))
        auth_code == 0 || close_and_throw(socket, Error("SASL authentication failed: $auth_code"))
        return socket
    else
        close_and_throw(socket, Error("unknown authentication code: $auth_code"))
    end
end

function authRequest(debug, len, socket, user, ::Nothing, host::String, krbsrvname::String, gssdelegation::Bool, style::AbstractPostgresStyle, client::Nothing=nothing)
    auth_code = ntoh(read(socket, Int32))
    debug && @info "auth code: $auth_code"
    if auth_code == 0
        return socket
    elseif auth_code == 2
        close_and_throw(socket, Error("kerberos v5 authentication not supported"))
    elseif auth_code == 3 || auth_code == 5 || auth_code == 10 || auth_code == 11 || auth_code == 12
        close_and_throw(socket, Error("server requested password authentication but no password was provided"))
    elseif auth_code == 7 || auth_code == 9
        gss_authenticate!(socket, style, host, krbsrvname, gssdelegation, debug)
        return socket
    elseif auth_code == 8
        close_and_throw(socket, Error("unexpected GSSAPI continuation message"))
    else
        close_and_throw(socket, Error("unknown authentication code: $auth_code"))
    end
end

# `host:port` for Reseau, with IPv6 literals bracketed (`[::1]:5432`) so the
# address parser doesn't reject the extra colons
function hostport_address(host::AbstractString, port::Integer)
    startswith(host, '/') && throw(PostgresInterfaceError("unix socket connections are not supported; provide a TCP host"))
    h = String(host)
    (startswith(h, '[') && endswith(h, ']')) && return string(h, ":", Int(port))
    return occursin(':', h) ? string("[", h, "]:", Int(port)) : string(h, ":", Int(port))
end

# A timeout option in nanoseconds: 0 (none) when it is unset, zero or negative,
# as libpq reads `connect_timeout`.
function timeout_ns(seconds::Union{Int, Nothing})
    (seconds === nothing || seconds <= 0) && return Int64(0)
    return min(Int64(seconds), Int64(9_000_000_000)) * 1_000_000_000
end

# The deadline of one connection attempt, as an absolute `time_ns()` instant:
# `connect_timeout` seconds from now, or 0 for none.
function connect_deadline(connect_timeout::Union{Int, Nothing})
    limit = timeout_ns(connect_timeout)
    return limit == 0 ? Int64(0) : Int64(time_ns()) + limit
end

# TLS wraps the transport's deadline error.
function is_deadline_error(err)
    err isa Reseau.IOPoll.DeadlineExceededError && return true
    return err isa Reseau.TLS.TLSError && err.cause isa Reseau.IOPoll.DeadlineExceededError
end

# A connection attempt also has a dial deadline, possibly inside an OpError.
function is_timeout(err)
    is_deadline_error(err) && return true
    err isa Reseau.HostResolvers.DialTimeoutError && return true
    err isa Reseau.HostResolvers.OpError || return false
    return err.err isa Reseau.HostResolvers.DialTimeoutError || err.err isa Reseau.IOPoll.DeadlineExceededError
end

timeout_error(address::String) = Error("timeout expired while connecting to $address")

# The code is SQLSTATE's connection_failure, so callers can tell a lost
# connection from a rejected statement without reading the message.
const READ_TIMEOUT_ERROR = Error("FATAL", "08006", "timeout expired while waiting for the server's reply",
                                 nothing, nothing, nothing, nothing, nothing, nothing, nothing, nothing,
                                 nothing, nothing, nothing, nothing, nothing, nothing)

# Dials within the attempt's `deadline` (0 for none) and leaves it on the socket
# as the read and write deadline, so the GSS or TLS negotiation, startup and
# authentication that follow share the same window.
function connectsocket(host::AbstractString, port::Integer, deadline::Int64)
    address = hostport_address(host, port)
    deadline == 0 && return Reseau.TCP.connect(address)
    socket = try
        Reseau.TCP.connect(address; deadline_ns=deadline)
    catch err
        is_timeout(err) && throw(timeout_error(address))
        rethrow()
    end
    Reseau.TCP.set_deadline!(socket, deadline)
    return socket
end

function tlsupgrade(
        socket::Reseau.TCP.Conn;
        connect_timeout::Union{Int, Nothing}=nothing,
        server_name::Union{String, Nothing}=nothing,
        verify_peer::Bool=true,
        ssl_cert::Union{String, Nothing}=nothing,
        ssl_key::Union{String, Nothing}=nothing,
        ssl_cacert::Union{String, Nothing}=nothing,
        ssl_capath::Union{String, Nothing}=nothing,
    )
    return tlsupgrade(socket, connect_timeout, server_name, verify_peer,
                      ssl_cert, ssl_key, ssl_cacert, ssl_capath)
end

function tlsupgrade(socket::Reseau.TCP.Conn, @nospecialize(connect_timeout::Union{Int, Nothing}),
                    @nospecialize(server_name::Union{String, Nothing}), verify_peer::Bool,
                    @nospecialize(ssl_cert::Union{String, Nothing}), @nospecialize(ssl_key::Union{String, Nothing}),
                    @nospecialize(ssl_cacert::Union{String, Nothing}), @nospecialize(ssl_capath::Union{String, Nothing}))
    ca_file = ssl_cacert === nothing ? ssl_capath : ssl_cacert
    handshake_timeout_ns = connect_timeout === nothing ? Int64(0) : Int64(connect_timeout) * 1_000_000_000
    sni = server_name isa String ? server_name : nothing

    # positional Config, split on the cert/key pair: the kwargs form (and >2
    # Union-valued args at once) is unresolvable dynamic dispatch under --trim
    config = if ssl_cert === nothing && ssl_key === nothing
        Reseau.TLS.Config(sni, verify_peer, verify_peer, Reseau.TLS.ClientAuthMode.NoClientCert,
                          nothing, nothing, ca_file, nothing, String[], UInt16[],
                          handshake_timeout_ns, Reseau.TLS.TLS1_2_VERSION, nothing, false)
    else
        Reseau.TLS.Config(sni, verify_peer, verify_peer, Reseau.TLS.ClientAuthMode.NoClientCert,
                          ssl_cert::String, ssl_key::String, ca_file, nothing, String[], UInt16[],
                          handshake_timeout_ns, Reseau.TLS.TLS1_2_VERSION, nothing, false)
    end
    tls_conn = Reseau.TLS.client(socket, config)
    try
        Reseau.TLS.handshake!(tls_conn)
        return tls_conn
    catch
        close(tls_conn)
        rethrow()
    end
end

# sslservername: TLS SNI override for when `host` is a pre-resolved address —
# SNI-routed servers (e.g. Neon) need the hostname on the TLS handshake even
# when the TCP dial goes to an IP.
#
# Encryption is negotiated in libpq's order: GSSAPI first when `gssencmode`
# asks for it and a ticket can be acquired, then TLS per `sslmode`. A GSS
# attempt that fails after the server accepted it (`prefer` only) is retried
# once on a fresh connection without GSSAPI, as libpq does.
function connect(host::String, port::Integer, dbname::String, user::String, @nospecialize(password::Union{String, Nothing}), debug::Bool, @nospecialize(application_name::Union{String, Nothing}), @nospecialize(options::Union{String, Nothing}), @nospecialize(connect_timeout::Union{Int, Nothing}), @nospecialize(sslmode::Union{String, Nothing}), @nospecialize(sslrootcert::Union{String, Nothing}), @nospecialize(sslcert::Union{String, Nothing}), @nospecialize(sslkey::Union{String, Nothing}), @nospecialize(sslcapath::Union{String, Nothing}), @nospecialize(sslservername::Union{String, Nothing}), @nospecialize(statement_timeout::Union{Int, Nothing}), @nospecialize(gssencmode::Union{String, Nothing}=nothing), @nospecialize(krbsrvname::Union{String, Nothing}=nothing), gssdelegation::Bool=false, style::AbstractPostgresStyle=PostgresStyle())
    # re-assert the @nospecialize'd params to their declared unions: the asserts give
    # inference the (static) union types without re-introducing per-argument
    # specialization, so the kwarg NamedTuples below have static types instead of
    # runtime apply_type — which `juliac --trim` can't resolve
    password_v = password::Union{String, Nothing}
    application_name_v = application_name::Union{String, Nothing}
    options_v = options::Union{String, Nothing}
    connect_timeout_v = connect_timeout::Union{Int, Nothing}
    sslmode_v = sslmode::Union{String, Nothing}
    sslrootcert_v = sslrootcert::Union{String, Nothing}
    sslcert_v = sslcert::Union{String, Nothing}
    sslkey_v = sslkey::Union{String, Nothing}
    sslcapath_v = sslcapath::Union{String, Nothing}
    sslservername_v = sslservername::Union{String, Nothing}
    statement_timeout_v = statement_timeout::Union{Int, Nothing}
    # The public constructors reject invalid modes with an ArgumentError before
    # getting here, so these checks are a backstop for direct callers. They run
    # before any dial, so no negotiation path (GSS included) skips either one.
    gssencmode_str = gssencmode === nothing ? "disable" : lowercase(gssencmode::String)
    gssencmode_str in GSSENCMODES || throw(Error("invalid gssencmode: $gssencmode_str"))
    sslmode_str = sslmode_v === nothing ? "prefer" : lowercase(sslmode_v::String)
    sslmode_str in SSLMODES || throw(Error("invalid sslmode: $sslmode_str"))
    krbsrvname_str = krbsrvname === nothing ? "postgres" : krbsrvname::String
    # GSS encryption is only attempted when initiator credentials (a ticket)
    # can be acquired; `require` without them fails before any dial, as in libpq
    try_gss = gssencmode_str != "disable"
    if try_gss && !gss_has_credentials(style)
        gssencmode_str == "require" && throw(Error("GSSAPI encryption required but no credential cache"))
        try_gss = false
    end
    # One deadline bounds the whole attempt, the GSS fallback's second dial
    # included, as libpq's connect_timeout does for one server address.
    deadline = connect_deadline(connect_timeout_v)
    try
        if try_gss
            socket = connectsocket(host, port, deadline)
            gss_used = true
            try
                gss = gss_encrypt(socket, style, host, krbsrvname_str, gssdelegation, debug)
                gss !== nothing && return _startup!(gss, debug, user, dbname, password_v, application_name_v, options_v, statement_timeout_v, host, krbsrvname_str, gssdelegation, style)
                gssencmode_str == "require" && throw(Error("server doesn't support GSSAPI encryption, but it was required"))
                # 'N': nothing was consumed beyond the one byte, so continue on
                # this connection with TLS or plaintext, as libpq does
                gss_used = false
                return _connect_tls!(socket, debug, user, dbname, password_v, application_name_v, options_v, sslmode_v, sslrootcert_v, sslcert_v, sslkey_v, sslcapath_v, sslservername_v, statement_timeout_v, host, krbsrvname_str, gssdelegation, style)
            catch err
                close(socket)
                (gss_used && gssencmode_str == "prefer") || rethrow()
                debug && @info "GSSAPI encryption attempt failed; retrying without it" exception=(err, catch_backtrace())
            end
        end
        socket = connectsocket(host, port, deadline)
        # Any failure from here on must close the socket: nothing else holds a
        # reference to it, and the transport has no finalizer, so an escaping
        # exception would leak the descriptor for the life of the process —
        # a pool or reconnect loop against a flapping server would hit EMFILE.
        try
            return _connect_tls!(socket, debug, user, dbname, password_v, application_name_v, options_v, sslmode_v, sslrootcert_v, sslcert_v, sslkey_v, sslcapath_v, sslservername_v, statement_timeout_v, host, krbsrvname_str, gssdelegation, style)
        catch
            close(socket)
            rethrow()
        end
    catch err
        is_timeout(err) && throw(timeout_error(hostport_address(host, port)))
        rethrow()
    end
end

# SSLRequest per `sslmode`, then the startup exchange on whichever transport
# resulted. Each branch calls `_startup!` on a concrete socket type, so the
# calls resolve statically.
function _connect_tls!(socket::Reseau.TCP.Conn, debug::Bool, user::String, dbname::String, @nospecialize(password::Union{String, Nothing}), @nospecialize(application_name::Union{String, Nothing}), @nospecialize(options::Union{String, Nothing}), @nospecialize(sslmode::Union{String, Nothing}), @nospecialize(sslrootcert::Union{String, Nothing}), @nospecialize(sslcert::Union{String, Nothing}), @nospecialize(sslkey::Union{String, Nothing}), @nospecialize(sslcapath::Union{String, Nothing}), @nospecialize(sslservername::Union{String, Nothing}), @nospecialize(statement_timeout::Union{Int, Nothing}), host::String, krbsrvname::String, gssdelegation::Bool, style::AbstractPostgresStyle)
    password_v = password::Union{String, Nothing}
    application_name_v = application_name::Union{String, Nothing}
    options_v = options::Union{String, Nothing}
    sslmode_v = sslmode::Union{String, Nothing}
    sslrootcert_v = sslrootcert::Union{String, Nothing}
    sslcert_v = sslcert::Union{String, Nothing}
    sslkey_v = sslkey::Union{String, Nothing}
    sslcapath_v = sslcapath::Union{String, Nothing}
    sslservername_v = sslservername::Union{String, Nothing}
    statement_timeout_v = statement_timeout::Union{Int, Nothing}
    # validated by connect
    sslmode_str = sslmode_v === nothing ? "prefer" : lowercase(String(sslmode_v))
    if sslmode_str != "disable"
        # send SSLRequest
        writemessage(socket, debug, '\0', Int32(80877103))
        mt = read(socket, UInt8)
        if mt == UInt8('S')
            # upgrade socket to tls and do handshake; the socket's connect
            # deadline bounds it
            tls = tlsupgrade(socket, nothing,
                             sslservername_v isa String ? sslservername_v : host,
                             sslmode_str == "verify-full",
                             sslcert_v, sslkey_v, sslrootcert_v, sslcapath_v)
            return _startup!(tls, debug, user, dbname, password_v, application_name_v, options_v, statement_timeout_v, host, krbsrvname, gssdelegation, style)
        elseif mt == UInt8('N')
            (sslmode_str == "require" || sslmode_str == "verify-full") && throw(Error("server does not support SSL"))
        elseif mt == UInt8('E')
            # The server may answer SSLRequest with an ErrorResponse (it could
            # not fork a backend, say). It is not authenticated yet, so its
            # text is not read or shown (CVE-2024-10977), as libpq does.
            close_and_throw(socket, Error("server sent an error response during SSL exchange"))
        else
            close_and_throw(socket, Error("unexpected response to SSLRequest: $(Char(mt))"))
        end
    end
    return _startup!(socket, debug, user, dbname, password_v, application_name_v, options_v, statement_timeout_v, host, krbsrvname, gssdelegation, style)
end

function _startup!(socket, debug::Bool, user::String, dbname::String, @nospecialize(password::Union{String, Nothing}), @nospecialize(application_name::Union{String, Nothing}), @nospecialize(options::Union{String, Nothing}), @nospecialize(statement_timeout::Union{Int, Nothing}), host::String, krbsrvname::String, gssdelegation::Bool, style::AbstractPostgresStyle)
    password_v = password::Union{String, Nothing}
    application_name_v = application_name::Union{String, Nothing}
    options_v = options::Union{String, Nothing}
    statement_timeout_v = statement_timeout::Union{Int, Nothing}
    writestartupmessage(socket, debug, user, dbname, application_name_v, something(options_v, ""))
    # read initial response
    mt, len = readheader(socket, debug, MAX_PREAUTH_MESSAGE_LEN)
    if mt == UInt8('E')
        # error
        close_and_throw_error_response(socket, len, debug)
    elseif mt == UInt8('R')
        authRequest(debug, len, socket, user, password_v, host, krbsrvname, gssdelegation, style)
    elseif mt == UInt8('v')
        # server version too old
        close_and_throw(socket, Error("server version too old"))
    end
    pid, skey, server_params = waitfor(style, socket, debug, 'K', 'Z'; max_message_len=MAX_PREAUTH_MESSAGE_LEN)
    uppercase(replace(get(server_params, "client_encoding", ""), "-" => "")) == "UTF8" ||
        close_and_throw(socket, Error("server did not confirm UTF8 client_encoding"))
    buffered = BufferedConn(socket)
    align_session_formats!(buffered, server_params, debug, statement_timeout_v)
    # Established: lift the connect deadline so it cannot cut off a later statement.
    Reseau.TCP.set_deadline!(socket isa Reseau.TCP.Conn ? socket : socket.tcp, 0)
    return buffered, pid, skey, server_params
end

# The text-format parsers only understand ISO dates and postgres-style
# intervals; against any other setting values decode into silently wrong dates
# or fail with an error that points nowhere near the cause. The server reports
# both in its startup ParameterStatus, so correct them only when they actually
# differ: a default server pays nothing, and no extra startup parameters are
# sent (poolers such as pgbouncer reject `options` unless it is allowlisted).
# The field-order half of DateStyle ("MDY"/"DMY"/"YMD") decides how ambiguous
# *input* like '01/02/2020' is read; only the output half has to be ISO. Keep
# whatever order the server was configured with so correcting the output format
# doesn't silently change what the user's literals mean.
function date_order(datestyle::AbstractString)
    for part in split(datestyle, ',')
        order = uppercase(strip(part))
        (order == "MDY" || order == "DMY" || order == "YMD") && return order
    end
    return "MDY"
end

function align_session_formats!(socket, server_params::Dict{String, String}, debug::Bool, @nospecialize(statement_timeout::Union{Int, Nothing})=nothing)
    if statement_timeout !== nothing
        exec(PostgresStyle(), socket, string("SET statement_timeout = ", statement_timeout::Int),
             debug, nothing, nothing, server_params)
    end
    # A parameter the server didn't report (a pooler may not forward it) must
    # be treated as unknown, i.e. corrected — assuming it is already right is
    # how intervals silently decode to zero.
    datestyle = get(server_params, "DateStyle", "")
    if isempty(datestyle)
        # unreported (a pooler may not forward ParameterStatus): setting just
        # the format half preserves whatever field order is configured
        # server-side, which we can't see — naming an order here would flip a
        # DMY session to MDY
        exec(PostgresStyle(), socket, "SET DateStyle = 'ISO'", debug,
             nothing, nothing, server_params)
        server_params["DateStyle"] = "ISO"
    elseif !startswith(datestyle, "ISO")
        wanted = string("ISO, ", date_order(datestyle))
        exec(PostgresStyle(), socket, string("SET DateStyle = '", wanted, "'"),
             debug, nothing, nothing, server_params)
        server_params["DateStyle"] = wanted
    end
    if get(server_params, "IntervalStyle", "") != "postgres"
        exec(PostgresStyle(), socket, "SET IntervalStyle = 'postgres'", debug,
             nothing, nothing, server_params)
        server_params["IntervalStyle"] = "postgres"
    end
    return
end

new_statement_name() = randstring(Random.RandomDevice(), 36)

# Send one segment, optionally closing an old statement first. With parameters
# (even an empty vector) include Bind and Execute before Sync so a transaction
# pooler cannot switch backends between Parse and Bind of an unnamed statement.
function send_prepare(style::AbstractPostgresStyle, socket, name::String, sql::String,
                      params::Union{Nothing, Vector{Union{String, Missing}}}, debug::Bool,
                      server_parameters, close_name, deferred::DeferredBegin)
    parse = ('P', name, sql, Int16(0))
    describe = ('D', UInt8('S'), name)
    if params === nothing
        writemessages(socket, debug, parse, describe, ('S',); close_name, deferred)
    else
        bind = ('B', "", name, Int16(0), bind_param_count(length(params)), Params(params), Int16(0))
        writemessages(socket, debug, parse, describe, bind, ('E', "", Int32(0)), ('S',); close_name, deferred)
    end
    read_begin!(style, socket, debug, server_parameters, deferred)
    close_name === nothing || read_empty(style, socket, debug, '3', "invalid CloseComplete length from server", server_parameters)
    return
end

_symbol(ptr, len) = ccall(:jl_symbol_n, Ref{Symbol}, (Ptr{UInt8}, Int), ptr, len)

# The replies to Parse and to Describe of the same statement: its parameter
# count and its result columns' names and type OIDs.
function readprepared(style::AbstractPostgresStyle, socket, name::String, debug::Bool,
                      server_parameters; sync::Bool=false)
    parsed = false
    try
        read_empty(style, socket, debug, '1', "invalid ParseComplete length from server", server_parameters)
        parsed = true
        description = read_description(style, socket, debug, server_parameters)
        if sync
            _, len = read_expected(style, socket, debug, 'Z'; server_parameters)
            read_ready_status(socket, len)
        end
        return description
    catch err
        if !(err isa Error)
            close(socket)
        elseif parsed && !isempty(name) && isopen(socket)
            # Parse succeeded, but Describe or Sync failed. Nobody can use
            # this name without its description. Preserve the original error.
            try
                close_statement(style, socket, name, debug, server_parameters)
            catch
                close(socket)
            end
        end
        rethrow()
    end
end

function read_description(style::AbstractPostgresStyle, socket, debug::Bool, server_parameters)
    cols = Symbol[]
    types = Int[]
    mt, len = read_expected(style, socket, debug, 't'; server_parameters)
    len >= 2 || close_and_throw(socket, Error("truncated ParameterDescription message from server"))
    nparams = Int(ntoh(read(socket, UInt16)))
    # the server truncates the count of a statement with more placeholders
    # than a Bind message can carry, but sends every type OID
    len == 2 + 4nparams || close_and_throw(socket, Error(len > 2 + 4MAX_BIND_PARAMS ?
        "statement has more than $MAX_BIND_PARAMS parameters, the most a Bind message can carry" :
        "invalid ParameterDescription length from server"))
    skipbytes!(socket, len - 2)
    mt, len = read_expected(style, socket, debug, 'T', 'n'; server_parameters)
    if mt == UInt8('n')
        len == 0 || close_and_throw(socket, Error("invalid NoData length from server"))
        return nparams, cols, types
    end
    len >= 2 || close_and_throw(socket, Error("truncated RowDescription message from server"))
    ncols = Int(ntoh(read(socket, Int16)))
    ncols >= 0 || close_and_throw(socket, Error("invalid RowDescription column count from server"))
    buf = readbody(socket, len - 2)
    i = 1
    # each field: name (cstring), table oid (4), column number (2),
    # type oid (4), type length (2), type modifier (4), format code (2).
    # All offsets are bounds-checked against the buffer actually received:
    # a short read or a malformed RowDescription must not read past it.
    GC.@preserve buf while i <= length(buf)
        stop = findnext(isequal(UInt8(0)), buf, i)
        stop === nothing && close_and_throw(socket, Error("truncated RowDescription message from server"))
        name = _symbol(pointer(buf, i), stop - i)
        i = stop + 1
        i + 17 <= length(buf) || close_and_throw(socket, Error("truncated RowDescription message from server"))
        typeId = Int(ntoh(unsafe_load(Ptr{Int32}(pointer(buf, i + 6)))))
        i += 18
        push!(types, typeId)
        push!(cols, name)
    end
    length(cols) == ncols || close_and_throw(socket, Error("RowDescription column count does not match its fields"))
    i == length(buf) + 1 || close_and_throw(socket, Error("RowDescription message has trailing bytes"))
    return nparams, cols, types
end

# One DataRow message, with its body fully read off the socket. Parsing from a
# buffer (instead of incrementally from the socket) means a failure while
# converting values — a bad cast, a user lift throwing — aborts at a message
# boundary, so the caller can drain the rest of the result and keep the
# connection usable.
struct DataRow
    buf::Vector{UInt8}
    names::Vector{Symbol}
    typeIds::Vector{Int}
    type_registry::Dict{Int, TypeInfo}
end

# (style types + behavior interface live in types.jl, included before this point)

function StructUtils.applyeach(::AbstractPostgresStyle, f, dr::DataRow)
    buf = dr.buf
    nbuf = length(buf)
    GC.@preserve buf begin
        nbuf >= 2 || throw(Error("truncated DataRow message from server"))
        ncols = Int(ntoh(unsafe_load(Ptr{Int16}(pointer(buf)))))
        # the protocol mandates one value per described column; anything else
        # (including a negative count, which is signed on the wire) would leave
        # the caller's row partly unfilled — an UndefRefError downstream
        (ncols == length(dr.names) && ncols == length(dr.typeIds)) ||
            throw(Error("DataRow column count does not match the row description"))
        pos = 3
        for i = 1:ncols
            # column lengths come off the wire: validate each against the
            # message actually received before reading the value
            pos + 3 <= nbuf || throw(Error("truncated DataRow message from server"))
            len = Int(ntoh(unsafe_load(Ptr{Int32}(pointer(buf, pos)))))
            pos += 4
            if len == -1
                # null
                f(dr.names[i], nothing)
            else
                (len >= 0 && pos + len - 1 <= nbuf) || throw(Error("truncated DataRow message from server"))
                bytes = @view buf[pos:pos+len-1]
                pos += len
                @inbounds applycast(f, dr.names[i], dr.typeIds[i], bytes, dr.type_registry)
            end
        end
        pos == nbuf + 1 || throw(Error("DataRow message has trailing bytes"))
    end
    return
end

# Resolve the intersection with StructUtils.applyeach(f, ::StructStyle, x).
# A StructStyle is not a row callback, so this argument order is invalid.
function StructUtils.applyeach(style::AbstractPostgresStyle,
                               callback::StructUtils.StructStyle,
                               dr::DataRow)
    throw(MethodError(StructUtils.applyeach, (style, callback, dr)))
end

# A batch consumes every reply before returning control to the caller. Hold
# the row bodies until fetch knows which Julia type to decode them into.
struct BufferedReply
    rows::Vector{Vector{UInt8}}
    tag::Union{Nothing, String}
end

struct Exec{S <: AbstractPostgresStyle, R <: Union{BufferedConn, BufferedReply}}
    style::S
    source::R
    names::Vector{Symbol}
    typeIds::Vector{Int}
    type_registry::Dict{Int, TypeInfo}
    server_parameters::Dict{String, String}
    debug::Bool
    command_tag::Base.RefValue{Union{Nothing, String}}
    rows_affected::Base.RefValue{Union{Nothing, Int}}
    # ReadyForQuery's transaction status: 'I' idle, 'T' in a transaction,
    # 'E' in a failed transaction. The server's own view, which is the only
    # thing that knows about a transaction opened by raw SQL.
    tx_status::Base.RefValue{UInt8}
end

Exec(style::AbstractPostgresStyle, source, names, typeIds, type_registry, server_parameters, debug::Bool) =
    Exec(style, source, names, typeIds, type_registry, server_parameters, debug,
         Ref{Union{Nothing, String}}(nothing), Ref{Union{Nothing, Int}}(nothing), Ref{UInt8}(UInt8('I')))

# Read ReadyForQuery's required one-byte transaction status.
function read_ready_status(socket, len)
    len == 1 || close_and_throw(socket, Error("invalid ReadyForQuery message length from server"))
    status = read(socket, UInt8)
    status in (UInt8('I'), UInt8('T'), UInt8('E')) ||
        close_and_throw(socket, Error("invalid ReadyForQuery transaction status from server"))
    socket isa BufferedConn && (socket.ready_status = status)
    return status
end

in_transaction_status(status::UInt8) = status == UInt8('T') || status == UInt8('E')

function commandComplete(len, socket)
    buf = readbody(socket, len)
    isempty(buf) && throw(Error("empty CommandComplete message from server"))
    findfirst(isequal(UInt8(0)), buf) == length(buf) ||
        throw(Error("invalid CommandComplete message from server"))
    # The validated terminator is the final byte of this owned message.
    pop!(buf)
    return String(buf)
end

function rows_affected_from_command_tag(tag::String)
    # Counts are optional. Inspect just the last field, including for
    # multi-word commands and INSERT tags with an OID before the count.
    hi = findlast(!isspace, tag)
    hi === nothing && return nothing
    sep = findprev(isspace, tag, hi)
    lo = sep === nothing ? firstindex(tag) : nextind(tag, sep)
    return tryparse(Int, SubString(tag, lo, hi))
end

# A row consumer that keeps nothing of a DataRow's bytes once it returns (every
# value it keeps is decoded to an owned value) can have each row's message read
# into one buffer in turn, instead of a new one per row.
struct ReusedRowBuffer{F}
    f::F
    buf::Vector{UInt8}
end
ReusedRowBuffer(f) = ReusedRowBuffer(f, UInt8[])
(r::ReusedRowBuffer)(i, row) = r.f(i, row)

rowbuffer(f) = nothing
rowbuffer(r::ReusedRowBuffer) = r.buf

# Typed consumers may retain the bytes. Only the untyped decoder reuses a buffer.
readrow!(::Nothing, socket, len) = read(socket, len)
function readrow!(buf::Vector{UInt8}, socket, len)
    resize!(empty!(buf), len)
    return resize!(buf, readbytes!(socket, buf, len))
end

# Read through CommandComplete or EmptyQueryResponse. Only the enclosing
# batch reads ReadyForQuery, once per Sync.
function read_reply(style::AbstractPostgresStyle, socket, debug::Bool, server_parameters::Dict{String, String})
    rows = Vector{UInt8}[]
    while true
        mt, len = read_expected(style, socket, debug, 'D', 'C', 'I', 'G', 'H'; server_parameters)
        if mt == UInt8('D')
            push!(rows, readbody(socket, len))
        elseif mt == UInt8('C')
            return BufferedReply(rows, commandComplete(len, socket))
        elseif mt == UInt8('I')
            len == 0 && isempty(rows) || close_and_throw(socket, Error("invalid EmptyQueryResponse from server"))
            return BufferedReply(rows, nothing)
        else
            # COPY FROM takes the rest of the batch as copy input.
            close_and_throw(socket, PostgresInterfaceError(
                "COPY cannot run in a batch; use Postgres.copy_from or Postgres.copy_to"))
        end
    end
end

# Share protocol handling across row consumers. The loop tracks COPY
# responses until ReadyForQuery so it can drain before reporting misuse.
@noinline function handle_result_message!(e::Exec{S, BufferedConn}, mt::UInt8, len) where {S}
    socket = e.source
    if mt == UInt8('Z')
        e.tx_status[] = read_ready_status(socket, len)
    elseif mt == UInt8('C')
        tag = commandComplete(len, socket)
        e.command_tag[] = tag
        e.rows_affected[] = rows_affected_from_command_tag(tag)
    elseif mt == UInt8('S')
        parameterStatus!(e.server_parameters, len, socket)
    elseif mt == UInt8('A') || mt == UInt8('N')
        dispatch_async!(e.style, socket, mt, len)
    elseif mt == UInt8('G')
        # COPY FROM STDIN ignores the Sync sent with Bind/Execute. A new
        # Sync after CopyFail lets the server return to ReadyForQuery.
        skipbytes!(socket, len)
        writemessages(socket, e.debug, ('f', "COPY FROM STDIN is not supported via execute"), ('S',))
    elseif mt in (UInt8('T'), UInt8('n'), UInt8('I'), UInt8('H'), UInt8('d'), UInt8('c'))
        # RowDescription, NoData, EmptyQueryResponse and the COPY OUT stream.
        skipbytes!(socket, len)
    else
        throw(Error("unexpected message type '$(Char(mt))' from server; connection protocol state is corrupted"))
    end
    return
end

# Preserve the server error and COPY mode while delivering rows or draining
# after a conversion failure. These belong to the statement, not to a row.
mutable struct ResultState
    server_error::Union{Nothing, Error}
    copy_in::Bool
    copy_out::Bool
end

# Only the consumer needs to specialize on the result type. Return one
# message body at a time, or nothing once we reach ReadyForQuery.
@noinline function read_result!(e::Exec, buf, state::ResultState, drain::Bool)
    while true
        mt, len = readheader(e.source, e.debug)
        if mt == UInt8('D')
            if !drain
                raw = readrow!(buf, e.source, len)
                length(raw) == len || throw(EOFError())
                return raw
            end
            skipbytes!(e.source, len)
        elseif mt == UInt8('E')
            state.server_error = errorResponse(len, e.source, e.debug)
        else
            handle_result_message!(e, mt, len)
            mt == UInt8('Z') && return nothing
            state.copy_in |= mt == UInt8('G')
            state.copy_out |= mt == UInt8('H')
        end
    end
end

@noinline function drain_result!(e::Exec, state::ResultState)
    try
        read_result!(e, nothing, state, true)
    catch
        abort_result!(e, state)
    end
    finish_result(state)
end

@noinline function abort_result!(e::Exec, state::ResultState)
    # A transport, protocol or notification callback failure can leave the
    # stream at an unknown position. Surface any earlier server error.
    abort(e.source)
    state.server_error === nothing || throw(state.server_error)
    rethrow()
end

function StructUtils.applyeach(::AbstractPostgresStyle, f, e::Exec)
    if e.source isa BufferedReply
        for (i, buf) in enumerate(e.source.rows)
            f(i, DataRow(buf, e.names, e.typeIds, e.type_registry))
        end
        tag = e.source.tag
        e.command_tag[] = tag
        e.rows_affected[] = tag === nothing ? nothing : rows_affected_from_command_tag(tag)
        return
    end
    state = ResultState(nothing, false, false)
    buf = rowbuffer(f)
    nrows = 0
    # One exception handler covers the full result. Only a failure inside
    # the row callback leaves us at a known message boundary.
    consuming = false
    try
        while true
            raw = read_result!(e, buf, state, false)
            raw === nothing && break
            nrows += 1
            row = DataRow(raw, e.names, e.typeIds, e.type_registry)
            consuming = true
            f(nrows, row)
            consuming = false
        end
    catch
        consuming || abort_result!(e, state)
        # Drain first. A server error encountered during the drain takes
        # precedence. Otherwise preserve the original callback exception.
        drain_result!(e, state)
        rethrow()
    end
    finish_result(state)
end

@noinline function finish_result(state::ResultState)
    # COPY misuse throws a clear client error; the stream was drained above,
    # so the connection stays usable. For copy-in the server error is just the
    # CopyFail artifact, so the client error wins; for copy-out a server error
    # is a genuine mid-stream failure (e.g. inside COPY (SELECT ...) TO
    # STDOUT) and is more informative than the misuse error.
    state.copy_in && throw(PostgresInterfaceError("COPY ... FROM STDIN is not supported via execute; use Postgres.copy_from"))
    state.server_error === nothing || throw(state.server_error)
    state.copy_out && throw(PostgresInterfaceError("COPY ... TO STDOUT is not supported via execute; use Postgres.copy_to"))
    return
end

function StructUtils.applyeach(style::AbstractPostgresStyle,
                               callback::StructUtils.StructStyle,
                               e::Exec)
    throw(MethodError(StructUtils.applyeach, (style, callback, e)))
end

function exec(style::S, socket::BufferedConn, stmtname::String,
              params::Vector{Union{String, Missing}}, names, typeIds,
              type_registry::Dict{Int, TypeInfo}, debug::Bool, rowlimit::Int=0,
              server_parameters::Dict{String, String}=Dict{String, String}(),
              deferred::DeferredBegin=DeferredBegin()) where {S <: AbstractPostgresStyle}
    #TODO: support binary format: here and in applycast
    npformats = Int16(0) # all params use text format
    nparams = bind_param_count(length(params))
    # bind, then execute, then sync
    writemessages(socket, debug, ('B', "", stmtname, npformats, nparams, Params(params), Int16(0)), ('E', "", Int32(rowlimit)), ('S',); deferred)
    read_begin!(style, socket, debug, server_parameters, deferred)
    return read_bind_result(style, socket, names, typeIds, type_registry, debug, server_parameters)
end

# A group contains only no-result Bind/Execute pairs followed by one Sync.
# Reading while writing is necessary even for a bounded group: a NOTICE may
# fill the server's output while a large parameter fills its input.
function exec_batch(style::AbstractPostgresStyle, socket::BufferedConn,
                    messages::Vector{UInt8}, count::Int,
                    server_parameters::Dict{String, String}, debug::Bool)
    # Normally the first failure triggers the abort and the second reports it.
    # A read timeout aborts inside the reader, before it can record the error.
    failures = Channel{Any}(2)
    writer = errormonitor(Threads.@spawn try
        write(socket, messages)
        flush(socket)
    catch err
        put!(failures, err)
        try
            abort(socket)
        catch
        end
    end)
    server_error = nothing
    completed = 0
    bound = false
    status = UInt8('I')
    try
        while true
            mt, len = readheader(socket, debug)
            if mt == UInt8('2')
                (len == 0 && !bound && completed < count && server_error === nothing) ||
                    throw(Error("unexpected BindComplete in executemany response"))
                bound = true
            elseif mt == UInt8('C')
                (bound && server_error === nothing) ||
                    throw(Error("unexpected CommandComplete in executemany response"))
                commandComplete(len, socket)
                completed += 1
                bound = false
            elseif mt == UInt8('E')
                server_error = something(server_error, errorResponse(len, socket, debug))
            elseif mt == UInt8('N')
                notice_callback(style, noticeResponse(len, socket))
            elseif mt == UInt8('A')
                notification_callback(style, notificationResponse(len, socket))
            elseif mt == UInt8('S')
                parameterStatus!(server_parameters, len, socket)
            elseif mt == UInt8('Z')
                status = read_ready_status(socket, len)
                (server_error !== nothing || (!bound && completed == count)) ||
                    throw(Error("incomplete executemany response from server"))
                status == (server_error === nothing ? UInt8('T') : UInt8('E')) ||
                    throw(Error("unexpected transaction status in executemany response"))
                break
            else
                throw(Error("unexpected message type '$(Char(mt))' in executemany response"))
            end
        end
        wait(writer)
        isready(failures) && throw(take!(failures))
        return status, server_error
    catch err
        # The caller still owns the connection lock. Stop and join the writer
        # before that lock can be released or the connection can be reused.
        put!(failures, err)
        try
            abort(socket)
        catch
        end
        wait(writer)
        server_error === nothing || throw(server_error)
        err === READ_TIMEOUT_ERROR && rethrow()
        cause = take!(failures)
        cause === err ? rethrow() : throw(cause)
    end
end

function read_bind_result(style::AbstractPostgresStyle, socket::BufferedConn, names::Vector{Symbol},
                          typeIds::Vector{Int}, type_registry::Dict{Int, TypeInfo}, debug::Bool,
                          server_parameters::Dict{String, String})
    read_empty(style, socket, debug, '2', "invalid BindComplete length from server", server_parameters)
    return Exec(style, socket, names, typeIds, type_registry, server_parameters, debug)
end

# Read a message that only acknowledges a step, and fail with `invalid` when it has a body.
function read_empty(style::AbstractPostgresStyle, socket, debug::Bool, code::Char, invalid::String, server_parameters)
    _, len = read_expected(style, socket, debug, code; server_parameters)
    len == 0 || close_and_throw(socket, Error(invalid))
    return
end

function exec(style::S, socket::BufferedConn, query::String, debug::Bool,
              tx_status_ref::Union{Nothing, Base.RefValue{UInt8}}=nothing,
              command_tag_ref::Union{Nothing, Base.RefValue{Union{Nothing, String}}}=nothing,
              server_parameters::Union{Nothing, Dict{String, String}}=nothing) where {S <: AbstractPostgresStyle}
    writemessages(socket, debug, ('Q', query))
    server_error = nothing
    tx_status = UInt8('I')
    try
        while true
            mt, len = readheader(socket, debug)
            if mt == UInt8('E')
                # Keep draining through ReadyForQuery before surfacing the
                # server error so the connection remains reusable.
                server_error = errorResponse(len, socket, debug)
            elseif mt == UInt8('Z')
                tx_status = read_ready_status(socket, len)
                # publish through the Ref as well: a failed statement (a
                # COMMIT hitting a deferred constraint) throws below, but its
                # ReadyForQuery status is authoritative and the caller's
                # transaction tracking must not go stale
                tx_status_ref === nothing || (tx_status_ref[] = tx_status)
                break
            elseif mt == UInt8('N')
                notice_callback(style, noticeResponse(len, socket))
            elseif mt == UInt8('A')
                notification_callback(style, notificationResponse(len, socket))
            elseif mt == UInt8('C')
                tag = commandComplete(len, socket)
                command_tag_ref === nothing || (command_tag_ref[] = tag)
            elseif mt == UInt8('S')
                server_parameters === nothing ? skipbytes!(socket, len) :
                    parameterStatus!(server_parameters, len, socket)
            elseif mt == UInt8('T') || mt == UInt8('D') || mt == UInt8('I')
                # Incidental simple-query result data.
                skipbytes!(socket, len)
            else
                close_and_throw(socket, Error("unexpected message type '$(Char(mt))' from server; connection protocol state is corrupted"))
            end
        end
    catch
        close(socket)
        server_error === nothing || throw(server_error)
        rethrow()
    end
    server_error === nothing || throw(server_error)
    return tx_status
end

exec(socket::BufferedConn, query::String, debug::Bool) = exec(PostgresStyle(), socket, query, debug)

# Run a query string that may hold several statements as one simple-query
# message, like libpq's PQexec, and return the command tag of each statement
# that completed. Row data is skipped. After an ErrorResponse the server skips
# the rest of the string; the first error is kept and surfaced once the stream
# reaches ReadyForQuery, so the connection stays usable.
function exec_script(style::S, socket::BufferedConn, query::String, debug::Bool,
                     tx_status_ref::Base.RefValue{UInt8},
                     server_parameters::Dict{String, String}) where {S <: AbstractPostgresStyle}
    writemessage(socket, debug, 'Q', query)
    tags = String[]
    server_error = nothing
    copy_in_statement = false
    try
        while true
            mt, len = readheader(socket, debug)
            if mt == UInt8('C')
                push!(tags, commandComplete(len, socket))
            elseif mt == UInt8('E')
                server_error = something(server_error, errorResponse(len, socket, debug))
            elseif mt == UInt8('Z')
                # publish through the Ref before any throw below: the
                # ReadyForQuery status is authoritative either way
                tx_status_ref[] = read_ready_status(socket, len)
                break
            elseif mt in (UInt8('T'), UInt8('D'), UInt8('I'), UInt8('H'), UInt8('d'), UInt8('c'))
                # row description / data row / empty query response, and
                # COPY ... TO STDOUT output: discarded like query rows
                skipbytes!(socket, len)
            elseif mt == UInt8('G')
                # CopyInResponse: the server is waiting on us for data. Abort
                # the copy with CopyFail (no Sync in the simple protocol) so the
                # stream returns to ready instead of deadlocking; a clear client
                # error is thrown below.
                skipbytes!(socket, len)
                copy_in_statement = true
                writemessage(socket, debug, 'f', "COPY FROM STDIN is not supported via execute_script")
            elseif mt == UInt8('N')
                notice_callback(style, noticeResponse(len, socket))
            elseif mt == UInt8('A')
                notification_callback(style, notificationResponse(len, socket))
            elseif mt == UInt8('S')
                parameterStatus!(server_parameters, len, socket)
            else
                close_and_throw(socket, Error("unexpected message type '$(Char(mt))' from server; connection protocol state is corrupted"))
            end
        end
    catch
        close(socket)
        server_error === nothing || throw(server_error)
        rethrow()
    end
    # for copy-in the server error is just the CopyFail artifact, so the
    # client error wins
    copy_in_statement && throw(PostgresInterfaceError("COPY ... FROM STDIN is not supported via execute_script; use Postgres.copy_from"))
    server_error === nothing || throw(server_error)
    return tags
end

function copy_in(style::S, socket, query::String, source::IO, debug::Bool) where {S <: AbstractPostgresStyle}
    writemessage(socket, debug, 'Q', query)
    error_msg = nothing
    copy_started = false
    extra_statement = false
    saw_noncopy_response = false
    try
        while true
            mt, len = readheader(socket, debug)
            if mt == UInt8('G')
                skipbytes!(socket, len)
                copy_started = true
                extra_statement |= saw_noncopy_response
                break
            elseif mt == UInt8('E')
                error_msg = errorResponse(len, socket, debug)
            elseif mt == UInt8('Z')
                # ReadyForQuery without CopyInResponse: the statement errored or
                # wasn't a COPY ... FROM STDIN; the stream is back at ready
                skipbytes!(socket, len)
                break
            elseif mt == UInt8('N')
                notice = noticeResponse(len, socket)
                notice_callback(style, notice)
            elseif mt == UInt8('A')
                notification = notificationResponse(len, socket)
                notification_callback(style, notification)
            else
                # Any command response before CopyInResponse belongs to a
                # separate statement in the simple-query string. Continue to
                # the COPY so the server cannot be left waiting for input, but
                # reject the call after the stream returns to ReadyForQuery.
                mt in (UInt8('C'), UInt8('T'), UInt8('D'), UInt8('I'),
                       UInt8('n'), UInt8('H'), UInt8('d'), UInt8('c')) &&
                    (saw_noncopy_response = true)
                skipbytes!(socket, len)
            end
        end
    catch
        # bailed mid-stream: the position is unknowable, never reuse the socket
        close(socket)
        # if the server reported an error before the connection died, surface
        # it over the raw IO error — it explains what actually went wrong
        error_msg === nothing || throw(error_msg)
        rethrow()
    end
    error_msg === nothing || throw(error_msg)
    copy_started || throw(PostgresInterfaceError("statement did not initiate COPY ... FROM STDIN"))
    try
        buf = Vector{UInt8}(undef, 16384)
        while !eof(source)
            n = readbytes!(source, buf, length(buf))
            n == 0 && break
            writemessage(socket, debug, 'd', view(buf, 1:n))
        end
        writemessage(socket, debug, 'c')
    catch
        # the user's data source failed mid-copy: abort the copy so the
        # connection returns to ready, then rethrow the source error
        try
            writemessage(socket, debug, 'f', "client-side data source failed")
            drain_to_ready!(socket, debug)
        catch
            close(socket)
        end
        rethrow()
    end
    error_msg = nothing
    second_copy = false
    copy_completed = false
    try
        while true
            mt, len = readheader(socket, debug)
            if mt == UInt8('E')
                copy_completed && (extra_statement = true)
                error_msg = errorResponse(len, socket, debug)
            elseif mt == UInt8('C')
                commandComplete(len, socket)
                if copy_completed
                    extra_statement = true
                else
                    copy_completed = true
                end
            elseif mt == UInt8('G')
                # a second CopyInResponse (multi-statement query string): the
                # server is waiting for more copy data, so abort with CopyFail
                # instead of deadlocking; a clear error is thrown below
                skipbytes!(socket, len)
                second_copy = true
                extra_statement = true
                writemessage(socket, debug, 'f', "copy_from supports a single COPY FROM STDIN statement")
            elseif mt == UInt8('N')
                notice = noticeResponse(len, socket)
                notice_callback(style, notice)
            elseif mt == UInt8('A')
                notification = notificationResponse(len, socket)
                notification_callback(style, notification)
            elseif mt == UInt8('Z')
                read_ready_status(socket, len)
                break
            else
                mt in (UInt8('T'), UInt8('D'), UInt8('I'), UInt8('n'),
                       UInt8('H'), UInt8('d'), UInt8('c')) &&
                    (extra_statement = true)
                skipbytes!(socket, len)
            end
        end
    catch
        # bailed mid-stream: the position is unknowable, never reuse the socket
        close(socket)
        error_msg === nothing || throw(error_msg)
        rethrow()
    end
    (extra_statement || second_copy) &&
        throw(PostgresInterfaceError("copy_from supports a single COPY ... FROM STDIN statement per call"))
    error_msg === nothing || throw(error_msg)
    copy_completed || throw(PostgresInterfaceError("COPY ... FROM STDIN did not complete"))
    return
end

function copy_out(style::S, socket, query::String, dest::IO, debug::Bool) where {S <: AbstractPostgresStyle}
    writemessage(socket, debug, 'Q', query)
    error_msg = nothing
    copy_started = false
    copy_completed = false
    extra_statement = false
    saw_noncopy_response = false
    wrong_direction = false
    try
        while true
            mt, len = readheader(socket, debug)
            if mt == UInt8('H')
                skipbytes!(socket, len)
                (copy_started || copy_completed || saw_noncopy_response) &&
                    (extra_statement = true)
                copy_started = true
            elseif mt == UInt8('d')
                write(dest, readbody(socket, len))
            elseif mt == UInt8('c')
                skipbytes!(socket, len)
            elseif mt == UInt8('C')
                commandComplete(len, socket)
                if copy_started && !copy_completed
                    copy_completed = true
                elseif copy_completed
                    extra_statement = true
                else
                    saw_noncopy_response = true
                end
            elseif mt == UInt8('G')
                # CopyInResponse: the statement was COPY ... FROM STDIN. The server
                # is now waiting on us for data, so abort the copy with CopyFail to
                # return the stream to ready instead of deadlocking.
                skipbytes!(socket, len)
                if copy_started || copy_completed
                    extra_statement = true
                else
                    wrong_direction = true
                end
                writemessage(socket, debug, 'f', "COPY FROM STDIN is not supported via copy_to")
            elseif mt == UInt8('E')
                copy_completed && (extra_statement = true)
                error_msg = errorResponse(len, socket, debug)
            elseif mt == UInt8('N')
                notice = noticeResponse(len, socket)
                notice_callback(style, notice)
            elseif mt == UInt8('A')
                notification = notificationResponse(len, socket)
                notification_callback(style, notification)
            elseif mt == UInt8('Z')
                read_ready_status(socket, len)
                break
            else
                if mt in (UInt8('T'), UInt8('D'), UInt8('I'), UInt8('n'))
                    if copy_started
                        extra_statement = true
                    else
                        saw_noncopy_response = true
                    end
                end
                skipbytes!(socket, len)
            end
        end
    catch
        # bailed mid-stream (socket failure, or the user's dest IO threw):
        # the position is unknowable, never reuse the socket
        close(socket)
        error_msg === nothing || throw(error_msg)
        rethrow()
    end
    (extra_statement || (copy_started && saw_noncopy_response)) &&
        throw(PostgresInterfaceError("copy_to supports a single COPY ... TO STDOUT statement per call"))
    wrong_direction && throw(PostgresInterfaceError("statement initiated COPY ... FROM STDIN; use Postgres.copy_from"))
    error_msg === nothing || throw(error_msg)
    copy_started || throw(PostgresInterfaceError("statement did not initiate COPY ... TO STDOUT"))
    copy_completed || throw(PostgresInterfaceError("COPY ... TO STDOUT did not complete"))
    return dest
end

function close_statement(style::AbstractPostgresStyle, socket, name::String, debug::Bool,
                         server_parameters::Union{Nothing, Dict{String, String}}=nothing)
    writemessages(socket, debug, ('C', UInt8('S'), name), ('S',))
    waitfor(style, socket, debug, '3', 'Z'; server_parameters=server_parameters)
    return
end

# The cancel key is a credential: anyone holding it can cancel that backend's
# queries for the life of the connection, so the CancelRequest goes over the
# same kind of encryption the connection it cancels uses: GSSAPI when that
# connection is GSS-encrypted, TLS when it is on TLS.
function cancel_request(host::String, port::Int, pid::Int32, skey::Int32, debug::Bool=false,
                        @nospecialize(sslmode::Union{String, Nothing}=nothing),
                        @nospecialize(sslrootcert::Union{String, Nothing}=nothing),
                        @nospecialize(sslcert::Union{String, Nothing}=nothing),
                        @nospecialize(sslkey::Union{String, Nothing}=nothing),
                        @nospecialize(sslcapath::Union{String, Nothing}=nothing),
                        @nospecialize(sslservername::Union{String, Nothing}=nothing),
                        @nospecialize(connect_timeout::Union{Int, Nothing}=nothing),
                        @nospecialize(gssencmode::Union{String, Nothing}=nothing),
                        @nospecialize(krbsrvname::Union{String, Nothing}=nothing),
                        gssdelegation::Bool=false, style::AbstractPostgresStyle=PostgresStyle())
    sslmode_v = sslmode::Union{String, Nothing}
    connect_timeout_v = connect_timeout::Union{Int, Nothing}
    sslmode_str = sslmode_v === nothing ? "prefer" : lowercase(String(sslmode_v))
    tls_required = sslmode_str == "require" || sslmode_str == "verify-full"
    gssencmode_str = gssencmode === nothing ? "disable" : lowercase(gssencmode::String)
    gss_required = gssencmode_str == "require"
    # a backstop, as in connect: an unknown mode would fall through to the
    # branches that may send the cancel key in cleartext
    gssencmode_str in GSSENCMODES || throw(Error("invalid gssencmode: $gssencmode_str"))
    sslmode_str in SSLMODES || throw(Error("invalid sslmode: $sslmode_str"))
    krbsrvname_str = krbsrvname === nothing ? "postgres" : krbsrvname::String
    socket = connectsocket(host, port, connect_deadline(connect_timeout_v))
    stream = socket
    refused = nothing
    sent = false
    try
        if gssencmode_str != "disable" && (gss_required || gss_has_credentials(style))
            gss = gss_encrypt(socket, style, host, krbsrvname_str, gssdelegation, debug)
            if gss !== nothing
                stream = gss
            elseif gss_required
                # never send the cancel key in the clear when GSS encryption was required
                refused = "server refused GSSAPI encryption on the cancel connection; not sending the cancel key in cleartext under gssencmode=$gssencmode_str"
            end
        end
        if stream === socket && refused === nothing && sslmode_str != "disable"
            writemessage(socket, debug, '\0', Int32(80877103))
            mt = read(socket, UInt8)
            if mt == UInt8('S')
                stream = tlsupgrade(socket, nothing,
                                    sslservername isa String ? sslservername::String : host,
                                    sslmode_str == "verify-full",
                                    sslcert::Union{String, Nothing}, sslkey::Union{String, Nothing},
                                    sslrootcert::Union{String, Nothing}, sslcapath::Union{String, Nothing})
            elseif tls_required
                # never send the cancel key in the clear when TLS was required
                refused = "server refused TLS on the cancel connection; not sending the cancel key in cleartext under sslmode=$sslmode_str"
            end
        end
        if refused === nothing
            buf = IOBuffer(Vector{UInt8}(undef, 16); write=true)
            write(buf, hton(Int32(16)))
            write(buf, hton(Int32(80877102)))  # CancelRequest code
            write(buf, hton(pid))
            write(buf, hton(skey))
            write(stream, take!(buf))
            flush(stream)
            sent = true
        end
    catch
        sent = false
    finally
        close(stream)
    end
    # refusing to send is a hard failure the caller must hear about, not a
    # silent no-op: the query they asked to cancel is still running
    refused === nothing || throw(PostgresInterfaceError(refused))
    return sent
end

include("../array_parsing.jl")
using .ArrayParsing

function __init__()
    _populate_default_type_registry!()
    return nothing
end

end
