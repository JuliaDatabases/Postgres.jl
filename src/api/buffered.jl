# Validation and ordinary protocol reads share this buffer. Only the owning
# Connection's lock may read from it or collect more transport input.
const Transport = Union{Reseau.TCP.Conn, Reseau.TLS.Conn, GSSConn}
mutable struct BufferedConn <: IO
    transport::Transport
    buffer::Vector{UInt8}
    pos::Int
    ended::Bool
    scratch::Vector{UInt8}
    read_timeout_ns::Int64 # longest wait for the server's next bytes; 0 for no limit
    ready_status::UInt8 # the transaction status in the last ReadyForQuery
end
BufferedConn(io::Transport) = BufferedConn(io, UInt8[], 1, false, Vector{UInt8}(undef, 8192), 0, UInt8('I'))
# `messages` that were read from `io` earlier, for a reader that expects the connection.
BufferedConn(io::BufferedConn, messages::Vector{UInt8}) =
    BufferedConn(io.transport, messages, 1, true, UInt8[], 0, UInt8('I'))

Base.isopen(io::BufferedConn) = isopen(io.transport)
Base.close(io::BufferedConn) = close(io.transport)
Base.flush(io::BufferedConn) = flush(io.transport)
Base.bytesavailable(io::BufferedConn) = length(io.buffer) - io.pos + 1
Base.eof(io::BufferedConn) = bytesavailable(io) == 0 && (!isopen(io) || !fill_buffer!(io))
Base.unsafe_write(io::BufferedConn, p::Ptr{UInt8}, n::UInt) = unsafe_write(io.transport, p, n)

function set_read_deadline!(io::BufferedConn, deadline_ns::Int64)
    transport = io.transport
    if transport isa Reseau.TCP.Conn
        Reseau.TCP.set_read_deadline!(transport, deadline_ns)
    elseif transport isa Reseau.TLS.Conn
        Reseau.TLS.set_read_deadline!(transport, deadline_ns)
    else
        set_read_deadline!(transport::GSSConn, deadline_ns)
    end
    return nothing
end

# Without a timeout the transport can fill large reads in one call. Otherwise
# return after each chunk so the next wait gets a fresh deadline. TLS and GSS
# deliver plaintext only after receiving a complete encrypted record.
function read_available!(io::BufferedConn, buf::AbstractVector{UInt8}, n::Int; allow_full_read::Bool=false)
    io.read_timeout_ns == 0 && return readbytes!(io.transport, buf, n; all=allow_full_read)
    set_read_deadline!(io, Int64(time_ns()) + io.read_timeout_ns)
    try
        return readbytes!(io.transport, buf, n; all=false)
    catch err
        is_deadline_error(err) || rethrow()
        # A reply that comes later would be taken for the next statement's.
        abort(io)
        throw(READ_TIMEOUT_ERROR)
    end
end

# Protocol fields are read a few bytes at a time and the transports read the
# socket on every call, so take whatever one transport read returns (up to the
# scratch size) into the buffer. Returns false at EOF.
function fill_buffer!(io::BufferedConn)::Bool
    io.ended && return false
    if io.pos > 1
        deleteat!(io.buffer, 1:io.pos-1)
        io.pos = 1
    end
    n = read_available!(io, io.scratch, length(io.scratch))
    n == 0 && (io.ended = true; return false)
    append!(io.buffer, @view(io.scratch[1:n]))
    return true
end

function Base.read(io::BufferedConn, ::Type{UInt8})
    bytesavailable(io) > 0 || fill_buffer!(io) || throw(EOFError())
    b = io.buffer[io.pos]
    io.pos += 1
    return b
end

# Message headers carry an Int32 length, so this runs once per protocol
# message. Base's `read(io, T)` reads through a heap-allocated `Ref`.
Base.read(io::BufferedConn, T::Union{Type{Int16}, Type{UInt16}, Type{Int32}, Type{UInt32}}) = read_fixed(io, T)

function read_fixed(io::BufferedConn, ::Type{T}) where {T}
    while bytesavailable(io) < sizeof(T)
        fill_buffer!(io) || throw(EOFError())
    end
    buf = io.buffer
    x = GC.@preserve buf unsafe_load(Ptr{T}(pointer(buf, io.pos)))
    io.pos += sizeof(T)
    return x
end

function Base.readbytes!(io::BufferedConn, buf::AbstractVector{UInt8}, nb::Integer=length(buf); all::Bool=true)
    n = Int(nb)
    n >= 0 || throw(ArgumentError("nb must be nonnegative"))
    length(buf) < n && resize!(buf, n)
    total = 0
    while total < n
        if bytesavailable(io) == 0
            if n - total >= length(io.scratch) && !io.ended
                k = read_available!(io, @view(buf[total+1:n]), n - total; allow_full_read=all)
                k == 0 && (io.ended = true; break)
                total += k
                all || break
                continue
            end
            fill_buffer!(io) || break
        end
        k = min(n - total, bytesavailable(io))
        copyto!(buf, total + 1, io.buffer, io.pos, k)
        io.pos += k
        total += k
        all || break
    end
    return total
end

# Collect at most one scratch buffer per call. Partial messages stay here,
# including when validation stops before all currently available bytes drain.
function consume_input!(io::BufferedConn)::Union{Int, Nothing}
    io.ended && return 0
    if io.pos > 1
        deleteat!(io.buffer, 1:io.pos-1)
        io.pos = 1
    end
    # This read never waits, but the last one's deadline would still fail it.
    io.read_timeout_ns == 0 || set_read_deadline!(io, Int64(0))
    transport = io.transport
    n = if transport isa Reseau.TCP.Conn
        Reseau.TCP.tryread!(transport, io.scratch)
    elseif transport isa Reseau.TLS.Conn
        Reseau.TLS.tryread!(transport, io.scratch)
    else
        tryread!(transport::GSSConn, io.scratch)
    end
    if n !== nothing
        n == 0 ? (io.ended = true) : append!(io.buffer, @view(io.scratch[1:n]))
    end
    return n
end

# Claim only a complete PostgreSQL message. Parse the returned view before
# collecting more input, which may compact or resize the shared buffer.
function take_frame!(io::BufferedConn)
    bytesavailable(io) >= 5 || return nothing
    pos = io.pos
    len = Int(ntoh(reinterpret(Int32, @view(io.buffer[pos+1:pos+4]))[1])) - 4
    (0 <= len <= MAX_MESSAGE_LEN) || throw(Error("invalid message length from server"))
    bytesavailable(io) >= 5 + len || return nothing
    frame = IOBuffer(@view(io.buffer[pos:pos+4+len]))
    io.pos += 5 + len
    return frame
end

# On failure, abort TCP first: TLS close must not wait to send close_notify.
function abort(io::BufferedConn)
    transport = io.transport
    transport isa Reseau.TLS.Conn && close(transport.tcp)
    close(transport)
    return nothing
end
