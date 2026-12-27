const JSONType = typeof(JSON.lazy("1"))

"""
    AbstractPostgresStyle <: StructUtils.StructStyle

Style hierarchy for customizing driver behavior, following the StructUtils "style"
pattern. Pass a custom style to `Connection(; style=MyStyle())` and overload the
behavior interface on it:

    Postgres.query_logging_enabled(::MyStyle) = true
    Postgres.query_logger(::MyStyle, event::Symbol, info::NamedTuple) = ...
    Postgres.notice_callback(::MyStyle, notice) = ...
    Postgres.notification_callback(::MyStyle, notification) = ...

`query_logger`'s `info` carries the SQL and the bound parameter values, so a
logger that writes them out will record whatever sensitive data those queries
carry — redact or omit `info.params` if the log is not as trusted as the
database.

Custom styles inherit the default row-materialization traits (lift/structlike/...),
which dispatch on `AbstractPostgresStyle`, and are used as the StructUtils style when
materializing query results — so `StructUtils.lift` overloads on a custom style apply
to row values too.
"""
abstract type AbstractPostgresStyle <: StructUtils.StructStyle end

"The default style: no query logging, NOTICE messages surface as `@warn`."
struct PostgresStyle <: AbstractPostgresStyle end

# behavior interface (style-first; overload on your own style)

"""
    Postgres.query_logging_enabled(style) -> Bool

Whether [`query_logger`](@ref Postgres.API.query_logger) should be called for
queries on connections using `style`. `false` by default, which also skips the
timing work the logger would need.
"""
query_logging_enabled(::AbstractPostgresStyle) = false

"""
    Postgres.query_logger(style, event::Symbol, info::NamedTuple)

Called after each query when
[`query_logging_enabled`](@ref Postgres.API.query_logging_enabled) is true for
`style`. `event` is `:execute`, `:batch`, `:execute_script`, `:copy_from`, or
`:copy_to`; `info` carries `sql`, `duration_ns`, `success`, the bound `params`
(for `:execute` and `:batch`), and `error` when the query failed. A
[`Batch`](@ref Postgres.Batch) logs each of its statements with the time that
the whole batch took.

`info.params` holds the query's parameter values, so a logger that records
them will record whatever sensitive data those queries carry.
"""
query_logger(::AbstractPostgresStyle, event::Symbol, info::NamedTuple) = nothing

"""
    Postgres.notice_callback(style, notice)

Called for each `NoticeResponse` the server sends. `notice` is a `Dict` of the
raw notice fields, keyed by their single-character protocol codes (`"M"` is
the message, `"S"` the severity). Emits the message as a `@warn` by default.
"""
function notice_callback(::AbstractPostgresStyle, notice)
    msg = get(notice, "M", "")
    !isempty(msg) && @warn msg
    return nothing
end

"""
    Postgres.notification_callback(style, notification::Notification)

Called for each asynchronous `NOTIFY` ([`Notification`](@ref
Postgres.API.Notification)) the connection reads while it connects, runs,
prepares, or closes a statement, or validates an idle connection. Does nothing
by default.

A connection reads only while it talks to the server: a notification sent while
it is idle reaches this callback when the connection next does one of these.
Use [`wait_for_notification`](@ref Postgres.wait_for_notification) on a
dedicated connection to wait for notifications on a channel.
"""
notification_callback(::AbstractPostgresStyle, notification) = nothing

StructUtils.fieldtagkey(::AbstractPostgresStyle) = :postgres
StructUtils.structlike(::AbstractPostgresStyle, ::Type{<:Number}) = false
StructUtils.structlike(::AbstractPostgresStyle, ::Type{<:JSON.LazyValue}) = false
StructUtils.lift(::AbstractPostgresStyle, ::Type{T}, x::T) where {T<:JSON.LazyValue} = x, nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{T}, x::T, tags) where {T<:JSON.LazyValue} = x, nothing


const PGDecimal = DataDecimals.DecimalValue{DataDecimals.Int256}
const NumericValue = Union{PGDecimal, String}
const MIN_DECIMAL_COEFFICIENT = BigInt(typemin(DataDecimals.Int256))
const MAX_DECIMAL_COEFFICIENT = BigInt(typemax(DataDecimals.Int256))

"""
    Postgres.PostgresRange{T}

A PostgreSQL range value (`int4range`, `numrange`, `tstzrange`, ...). `lower`
and `upper` are the bounds (`missing` when unbounded), `lower_inclusive` and
`upper_inclusive` indicate whether each bound is inclusive, and `empty` is
`true` for the empty range.
"""
struct PostgresRange{T}
    lower::Union{T, Missing}
    upper::Union{T, Missing}
    lower_inclusive::Bool
    upper_inclusive::Bool
    empty::Bool

    function PostgresRange{T}(lower, upper, lower_inclusive::Bool,
                              upper_inclusive::Bool, empty::Bool) where {T}
        converted_lower = ismissing(lower) ? missing : convert(T, lower)
        converted_upper = ismissing(upper) ? missing : convert(T, upper)
        return new{T}(converted_lower, converted_upper, lower_inclusive,
                      upper_inclusive, empty)
    end
end

# ── CastFn: trim-safe type-erased value caster (the Reseau TaskFn pattern) ──
# A per-callable-type @generated @cfunction whose first C argument is the callable
# (Ref{F}), so the parser call inside the trampoline is concretely dispatched; the
# registry invocation is a ccall through the stored pointer — statically resolvable
# under `juliac --trim`, where a `Function`-typed field call is open-set dynamic
# dispatch. The C signature is primitive-only (the verifier rejects boxed-Any
# cfunction signatures): value/registry/result cross as raw pointers to
# caller-GC.@preserve'd objects. `_root` keeps the callable alive.

struct _CastCallWrapper <: Function end

@generated function _cast_gen_fptr(::Type{F}) where F
    quote
        @cfunction($(_CastCallWrapper()), Cvoid, (Ref{$F}, Ptr{Cvoid}, Ptr{Cvoid}, Ptr{Cvoid}))
    end
end

struct CastFn
    ptr::Ptr{Cvoid}       # @cfunction pointer (specialized per callable type F)
    objptr::Ptr{Cvoid}    # pointer to the callable object
    _root::Any            # GC root — prevents collection, never dispatched on
end

function CastFn(callable::F) where F
    ptr = _cast_gen_fptr(F)
    objref = Base.cconvert(Ref{F}, callable)
    objptr = Ptr{Cvoid}(Base.unsafe_convert(Ref{F}, objref))
    return CastFn(ptr, objptr, objref)
end

CastFn(callable::CastFn) = callable

struct TypeInfo
    julia_type::Type
    parser::Union{CastFn, Nothing}
end

# convenience: registry entries and register_type! keep passing plain functions
TypeInfo(julia_type::Type, parser::Function) = TypeInfo(julia_type, CastFn(parser))

function (::_CastCallWrapper)(f::F, valptr::Ptr{Cvoid}, regptr::Ptr{Cvoid}, outptr::Ptr{Cvoid}) where {F}
    valref = unsafe_pointer_to_objref(valptr)::Base.RefValue{Any}
    out = unsafe_pointer_to_objref(outptr)::Base.RefValue{Any}
    registry = unsafe_pointer_to_objref(regptr)::Dict{Int, TypeInfo}
    out[] = f(valref[]::String, registry)
    return nothing
end

@inline function (c::CastFn)(val::String, registry::Dict{Int, TypeInfo})
    valref = Ref{Any}(val)
    out = Ref{Any}(nothing)
    GC.@preserve valref out registry begin
        ccall(c.ptr, Cvoid, (Ptr{Cvoid}, Ptr{Cvoid}, Ptr{Cvoid}, Ptr{Cvoid}), c.objptr, pointer_from_objref(valref), pointer_from_objref(registry), pointer_from_objref(out))
    end
    return out[]
end

const PGTimestamp = Durations.Timestamp{Dates.Microsecond}

const IntervalType = Union{Dates.Period, Dates.CompoundPeriod}

# Populated in `_populate_default_type_registry!` (called from API.__init__): the
# entries hold CastFn @cfunction pointers, which must be created at runtime — a
# precompile-time-built const would serialize stale pointers into the image
# (bus error on first use).
const DEFAULT_TYPE_REGISTRY = Dict{Int, TypeInfo}()

function _populate_default_type_registry!()
    merge!(DEFAULT_TYPE_REGISTRY, Dict{Int, TypeInfo}(
    23 => TypeInfo(Int32, nothing),
    26 => TypeInfo(Cuint, nothing),
    20 => TypeInfo(Int64, nothing),
    21 => TypeInfo(Int16, nothing),
    16 => TypeInfo(Bool, nothing),
    3802 => TypeInfo(JSONType, nothing),
    114 => TypeInfo(JSONType, nothing),
    25 => TypeInfo(String, nothing),
    1043 => TypeInfo(String, nothing),
    1042 => TypeInfo(String, nothing),
    24 => TypeInfo(String, nothing),
    19 => TypeInfo(String, nothing),
    2950 => TypeInfo(UUID, nothing),
    700 => TypeInfo(Float32, nothing),
    701 => TypeInfo(Float64, nothing),
    1700 => TypeInfo(NumericValue, (val, registry) -> parse_numeric(val)),
    1114 => TypeInfo(PGTimestamp, (val, registry) -> pg_parse_timestamp(val)),
    1184 => TypeInfo(PGTimestamp, (val, registry) -> pg_parse_timestamp(val)),
    1082 => TypeInfo(Date, nothing),
    1083 => TypeInfo(Time, nothing),
    1186 => TypeInfo(IntervalType, (val, registry) -> parse_interval(val)),
    17 => TypeInfo(Vector{UInt8}, nothing),
    18 => TypeInfo(Char, nothing),
    1560 => TypeInfo(Bool, nothing),
    1000 => TypeInfo(Vector{Bool}, nothing),
    1001 => TypeInfo(Vector{Vector{UInt8}}, (val, registry) -> parse_array_by_oid(val, 17, registry)),
    1002 => TypeInfo(Vector{Char}, (val, registry) -> parse_array_by_oid(val, 18, registry)),
    1005 => TypeInfo(Vector{Int16}, nothing),
    1007 => TypeInfo(Vector{Int32}, nothing),
    1016 => TypeInfo(Vector{Int64}, nothing),
    1021 => TypeInfo(Vector{Float32}, nothing),
    1022 => TypeInfo(Vector{Float64}, nothing),
    1009 => TypeInfo(Vector{String}, nothing),
    1014 => TypeInfo(Vector{String}, nothing),
    1015 => TypeInfo(Vector{String}, nothing),
    1115 => TypeInfo(Vector{PGTimestamp}, (val, registry) -> parse_array_by_oid(val, 1114, registry)),
    1182 => TypeInfo(Vector{Date}, (val, registry) -> parse_array_by_oid(val, 1082, registry)),
    1183 => TypeInfo(Vector{Time}, (val, registry) -> parse_array_by_oid(val, 1083, registry)),
    1185 => TypeInfo(Vector{PGTimestamp}, (val, registry) -> parse_array_by_oid(val, 1184, registry)),
    1187 => TypeInfo(Vector{IntervalType}, (val, registry) -> parse_array_by_oid(val, 1186, registry)),
    1231 => TypeInfo(Vector{NumericValue}, (val, registry) -> parse_array_by_oid(val, 1700, registry)),
    199 => TypeInfo(Vector{JSONType}, (val, registry) -> parse_array_by_oid(val, 114, registry)),
    2951 => TypeInfo(Vector{UUID}, (val, registry) -> parse_array_by_oid(val, 2950, registry)),
    3807 => TypeInfo(Vector{JSONType}, (val, registry) -> parse_array_by_oid(val, 3802, registry)),
    3904 => TypeInfo(PostgresRange{Int32}, (val, registry) -> parse_range(val, 23, registry)),
    3926 => TypeInfo(PostgresRange{Int64}, (val, registry) -> parse_range(val, 20, registry)),
    3906 => TypeInfo(PostgresRange{NumericValue}, (val, registry) -> parse_range(val, 1700, registry)),
    3908 => TypeInfo(PostgresRange{PGTimestamp}, (val, registry) -> parse_range(val, 1114, registry)),
    3910 => TypeInfo(PostgresRange{PGTimestamp}, (val, registry) -> parse_range(val, 1184, registry)),
    3912 => TypeInfo(PostgresRange{Date}, (val, registry) -> parse_range(val, 1082, registry)),
    ))
    return nothing
end

default_type_info(oid::Int) = get(DEFAULT_TYPE_REGISTRY, oid, TypeInfo(String, nothing))

type_info(registry::Dict{Int, TypeInfo}, oid::Int) = get(() -> default_type_info(oid), registry, oid)

@inline function juliatype(f, oid::Int, registry::Dict{Int, TypeInfo})
    info = type_info(registry, oid)
    return f(info.julia_type)
end

function register_type!(registry::Dict{Int, TypeInfo}, oid::Integer, julia_type::Type; parser::Union{Function, Nothing}=nothing)
    registry[Int(oid)] = TypeInfo(julia_type, parser)
    return registry
end

@inline function tzoffset_seconds(offset::AbstractString)
    isempty(offset) && return 0
    sign = offset[1] == '-' ? -1 : 1
    digits = replace(String(offset[2:end]), ":" => "")
    isempty(digits) && return 0
    hours = parse(Int, digits[1:2])
    mins = length(digits) >= 4 ? parse(Int, digits[3:4]) : 0
    # pre-standardization (LMT-era) timestamps in named zones carry a seconds
    # field ("+05:21:10"); dropping it silently shifts the decoded value
    secs = length(digits) >= 6 ? parse(Int, digits[5:6]) : 0
    return sign * (hours * 3600 + mins * 60 + secs)
end

# ── hand-rolled postgres text-format date/time parsing ──────────────────────
# The wire formats are fixed-layout ("YYYY-MM-DD", "HH:MM:SS[.ffffff]",
# "YYYY-MM-DD HH:MM:SS[.ffffff][±TZ]"), so direct digit extraction is both faster
# than the generic Dates machinery and — decisive under `juliac --trim` — fully
# static: Parsers' dateformat path iterates a type-erased Vector{AbstractDateToken},
# which is dynamic dispatch per token. Time supports nanoseconds; DateTime supports only milliseconds. Keep the
# fraction until the target type is known.
@inline _pg_digit(b::UInt8)::Int = Int(b - UInt8('0'))
@inline _pg_isdigit(b::UInt8)::Bool = UInt8('0') <= b <= UInt8('9')

# The year is normally 4 digits but PostgreSQL emits more beyond year 9999, so
# scan it rather than assuming a fixed width. Returns the date and the offset
# just past it. The digit-count bound and separator checks matter: an ISO year
# is zero-padded to at least 4 digits, so accepting fewer would silently
# mis-decode other DateStyle renderings ("03-04-2020" is Postgres-style for
# 2020-03-04, not year 3), and an unbounded scan would overflow Int on
# adversarial input.
@inline function _pg_date_at_end(c, o::Int)
    y = 0
    i = o
    n = length(c)
    while i <= n && _pg_isdigit(c[i])
        y = y * 10 + _pg_digit(c[i])
        i += 1
    end
    ndigits = i - o
    (4 <= ndigits <= 9) || throw(ArgumentError("invalid postgres date"))
    (i + 5 <= n && c[i] == UInt8('-') && c[i+3] == UInt8('-') &&
     _pg_isdigit(c[i+1]) && _pg_isdigit(c[i+2]) && _pg_isdigit(c[i+4]) && _pg_isdigit(c[i+5])) ||
        throw(ArgumentError("invalid postgres date"))
    m = _pg_digit(c[i+1]) * 10 + _pg_digit(c[i+2])
    d = _pg_digit(c[i+4]) * 10 + _pg_digit(c[i+5])
    return Date(y, m, d), i + 6
end

@inline _pg_date_at(c, o::Int)::Date = first(_pg_date_at_end(c, o))

@inline function _pg_hms_at(c, o::Int)
    h = _pg_digit(c[o]) * 10 + _pg_digit(c[o+1])
    mi = _pg_digit(c[o+3]) * 10 + _pg_digit(c[o+4])
    se = _pg_digit(c[o+6]) * 10 + _pg_digit(c[o+7])
    ns = 0
    i = o + 8
    if i <= length(c) && c[i] == UInt8('.')
        i += 1
        mult = 100_000_000
        while i <= length(c) && _pg_isdigit(c[i])
            if mult > 0
                ns += _pg_digit(c[i]) * mult
                mult ÷= 10
            end
            i += 1
        end
    end
    return h, mi, se, ns
end

# `"char"` output: byte 0 renders as an empty string. High bytes render as
# backslash-octal on current PostgreSQL releases, while PostgreSQL 14 can send
# the raw byte. A backslash byte itself renders as a lone "\\", so only the
# exact 4-byte escape shapes are decoded.
function pg_parse_char(s::String)
    isempty(s) && return '\0'
    c = codeunits(s)
    # Indexing a String that contains one raw high byte produces Julia's
    # invalid-UTF8 Char sentinel. The PostgreSQL type is one byte, so decode
    # that byte value directly.
    length(c) == 1 && return Char(c[1])
    if length(c) == 4 && c[1] == UInt8('\\') &&
       UInt8('0') <= c[2] <= UInt8('3') && UInt8('0') <= c[3] <= UInt8('7') && UInt8('0') <= c[4] <= UInt8('7')
        return Char((_pg_digit(c[2]) << 6) | (_pg_digit(c[3]) << 3) | _pg_digit(c[4]))
    end
    if length(c) == 4 && c[1] == UInt8('\\') &&
       (c[2] == UInt8('x') || c[2] == UInt8('X'))
        return Char((hexnibble(c[3]) << 4) | hexnibble(c[4]))
    end
    return s[1]
end

function pg_parse_date(s::AbstractString)::Date
    c = codeunits(s)
    _check_temporal_special(s, "date")
    length(c) >= 10 || throw(ArgumentError("invalid postgres date"))
    return _pg_date_at(c, 1)
end

function pg_parse_time(s::AbstractString)::Time
    c = codeunits(s)
    length(c) >= 8 || throw(ArgumentError("invalid postgres time"))
    h, mi, se, ns = _pg_hms_at(c, 1)
    # postgres permits '24:00:00' as a time value; Julia's Time does not
    h == 24 && throw(PostgresInterfaceError("postgres time value \"$s\" cannot be represented as a Julia Time"))
    ms, remainder = divrem(ns, 1_000_000)
    us, ns = divrem(remainder, 1_000)
    return Time(h, mi, se, ms, us, ns)
end

@noinline _reject_temporal_special(s::AbstractString, what::String) =
    throw(PostgresInterfaceError("postgres $what value \"$s\" cannot be represented as a Julia $(what == "date" ? "Date" : "DateTime")"))

@inline function _check_temporal_special(s::AbstractString, what::String)
    (s == "infinity" || s == "-infinity") && _reject_temporal_special(s, what)
    # BC years are a different numbering than Julia's (proleptic, no year 0),
    # so decoding them as AD would silently produce the wrong date
    endswith(s, " BC") && throw(PostgresInterfaceError("postgres BC $what value \"$s\" is not supported"))
    return
end

function pg_parse_datetime(s::AbstractString)::DateTime
    c = codeunits(s)
    _check_temporal_special(s, "timestamp")
    length(c) >= 19 || throw(ArgumentError("invalid postgres timestamp"))
    # the time starts one space past the date, whose year may be wider than 4
    d, after_date = _pg_date_at_end(c, 1)
    h, mi, se, ns = _pg_hms_at(c, after_date + 1)
    return DateTime(Dates.year(d), Dates.month(d), Dates.day(d), h, mi, se, ns ÷ 1_000_000)
end

# Decode in wide Unix-epoch ticks so both timezone adjustment and the final
# range check happen before narrowing. Timestamp arithmetic itself wraps at
# Int64 limits, and a local time can be outside the range while UTC fits.
pg_parse_timestamp(s::AbstractString) = pg_parse_timestamp(s, PGTimestamp)
pg_parse_timestamp(s::AbstractString, ::Type{Durations.Timestamp}) = pg_parse_timestamp(s, Durations.Timestamp{Dates.Nanosecond})

function pg_parse_timestamp(s::AbstractString, ::Type{Durations.Timestamp{P}}) where {P}
    _check_temporal_special(s, "timestamp")
    c = codeunits(s)
    length(c) >= 19 || throw(ArgumentError("invalid postgres timestamp"))
    d, after_date = _pg_date_at_end(c, 1)
    h, mi, se, ns = _pg_hms_at(c, after_date + 1)
    Time(h, mi, se) # validate the clock fields
    offset_at = findnext(ch -> ch == '+' || ch == '-', s, after_date + 1)
    offset = offset_at === nothing ? 0 : tzoffset_seconds(SubString(s, offset_at))
    days = Int128(Dates.value(d)) - Dates.value(Date(1970, 1, 1))
    nanoseconds = days * 86_400_000_000_000 + (h * 3600 + mi * 60 + se - offset) * Int128(1_000_000_000) + ns
    ticks, remainder = divrem(nanoseconds, Dates.value(convert(Dates.Nanosecond, P(1))))
    iszero(remainder) || throw(InexactError(:pg_parse_timestamp, Durations.Timestamp{P}, s))
    typemin(Int64) <= ticks <= typemax(Int64) ||
        throw(PostgresInterfaceError("postgres timestamp is outside the range of Durations.Timestamp{$P}; select it as text or request a wider-range Timestamp resolution"))
    return Durations.Timestamp{P}(Dates.UTInstant(P(Int64(ticks))))
end

# timestamp(tz) column into a Date field: the UTC date, as for DateTime fields
pg_parse_date_any(s::AbstractString)::Date = occursin(':', s) ? Date(pg_parse_datetime_any(s)) : pg_parse_date(s)

# timestamp(tz) column into a Time field: the UTC time of day
function pg_parse_time_any(s::AbstractString)::Time
    # "infinity" has no space and would otherwise reach the time parser
    _check_temporal_special(s, "timestamp")
    return occursin(' ', s) ? convert(Time, pg_parse_timestamp(s)) : pg_parse_time(s)
end

# Integer fields also read integral numeric text such as "12.00". Out-of-range
# values throw InexactError; other non-integer text throws the parser's error.
function pg_parse_integer(::Type{T}, s::AbstractString) where {T <: Integer}
    x = Parsers.tryparse(T, s)
    x === nothing || return x
    wide = Parsers.tryparse(Int128, s)
    if wide === nothing
        dot = findfirst(==('.'), s)
        if dot !== nothing && all(==('0'), SubString(s, dot + 1))
            wide = Parsers.tryparse(Int128, SubString(s, 1, dot - 1))
        end
    end
    wide === nothing && return Parsers.parse(T, s)
    return convert(T, wide)
end

# timestamptz column into a DateTime field: sniff a trailing offset/Z
function pg_parse_datetime_any(s::AbstractString)::DateTime
    isempty(s) && throw(ArgumentError("invalid postgres timestamp"))
    ch = s[end]
    if ch == 'Z' || (length(s) >= 20 && (any(isequal('+'), SubString(s, 20)) || any(isequal('-'), SubString(s, 20))))
        return parse_timestamptz(String(s))
    end
    return pg_parse_datetime(s)
end

@inline function parse_timestamptz(val::String)
    lastindex(val) == 0 && throw(ArgumentError("invalid postgres timestamptz"))
    # timestamptz output puts " BC" after the zone offset, so the check inside
    # pg_parse_datetime (which sees only the offset-stripped prefix) can't
    # catch it; check the full value here
    _check_temporal_special(val, "timestamp")
    if val[end] == 'Z'
        ts = SubString(val, 1, prevind(val, lastindex(val)))
        return pg_parse_datetime(ts)
    end
    space_idx = findfirst(isequal(' '), val)
    space_idx === nothing && return pg_parse_datetime(val)
    offset_idx = nothing
    i = lastindex(val)
    while i > space_idx
        c = val[i]
        if c == '+' || c == '-'
            offset_idx = i
            break
        end
        i = prevind(val, i)
    end
    offset_idx === nothing && return pg_parse_datetime(val)
    ts = SubString(val, 1, prevind(val, offset_idx))
    dt = pg_parse_datetime(ts)
    offset = SubString(val, offset_idx)
    seconds = tzoffset_seconds(offset)
    return dt - Dates.Second(seconds)
end

function parse_numeric(val::String, on_overflow::Symbol=:warn)::NumericValue
    @static if pkgversion(Parsers) >= v"3"
        # PostgreSQL emits fixed-point numeric text. The native decimal parser
        # preserves its coefficient and scale without an intermediate BigInt.
        # Longer coefficients and exponents retain the scale, bounds and error
        # behavior of the fallback below.
        if sizeof(val) <= 77 && !any(c -> c == 'e' || c == 'E', val)
            value = Parsers.tryparse(PGDecimal, val)
            value !== nothing && DataDecimals.scale(value) <= 16383 && return value
        end
    end
    num = parse_numeric_parts(val)
    if num !== nothing && num.scale <= 16383 && MIN_DECIMAL_COEFFICIENT <= num.coeff <= MAX_DECIMAL_COEFFICIENT
        return PGDecimal(DataDecimals.Int256(num.coeff), num.scale)
    end
    message = "postgres numeric cannot be represented exactly as DecimalValue{Int256}; select it as text or use a custom parser"
    on_overflow === :error && throw(PostgresInterfaceError(message))
    # Do not put database values in the warning: they can contain private data.
    @warn message * "; returning the original text (numeric_overflow=:error makes this an error)"
    return val
end

function parse_decimal(::Type{T}, val::String) where {T<:DataDecimals.AbstractDecimal}
    @static if pkgversion(Parsers) >= v"3"
        if T <: Union{DataDecimals.Decimal, DataDecimals.DecimalValue} &&
           sizeof(val) <= 77 && !any(c -> c == 'e' || c == 'E', val)
            value = Parsers.tryparse(T, val; rounding=DataDecimals.RoundExact)
            value !== nothing && return value
        end
    end
    num = parse_numeric_parts(val)
    num === nothing && throw(InexactError(:parse_decimal, T, val))
    # Preserve the requested scale for variable-scale values. Fixed-scale
    # conversion from an exact rational must preserve the value or throw.
    T <: DataDecimals.DecimalValue && return T(num.coeff, num.scale)
    return T(num.coeff // big(10)^num.scale)
end

function parse_numeric_parts(val::String)
    stripped = strip(val)
    stripped == "" && throw(PostgresInterfaceError("invalid numeric text"))
    lowered = lowercase(stripped)
    (lowered == "nan" || lowered == "infinity" || lowered == "-infinity" || lowered == "+infinity") && return nothing
    sign = 1
    if stripped[1] == '-'
        sign = -1
        stripped = stripped[2:end]
    elseif stripped[1] == '+'
        stripped = stripped[2:end]
    end
    exp_index = findfirst(c -> c == 'e' || c == 'E', stripped)
    exp_val = 0
    if exp_index !== nothing
        # PostgreSQL numeric supports 131072 integer and 16383 fractional digits;
        # bound the exponent so a bogus value can't drive an enormous BigInt
        # scaling below (tryparse so an oversized exponent reports the same
        # error as an out-of-range one, rather than an OverflowError)
        parsed_exp = tryparse(Int, stripped[exp_index + 1:end])
        # compared without abs: abs(typemin(Int)) wraps back to itself and
        # would slip past the bound
        (parsed_exp === nothing || parsed_exp < -100_000 || parsed_exp > 100_000) &&
            throw(PostgresInterfaceError("postgres numeric exponent out of range: $stripped"))
        exp_val = parsed_exp
        stripped = stripped[1:exp_index - 1]
    end
    parts = split(stripped, '.'; limit=2)
    int_part = parts[1]
    frac_part = length(parts) == 2 ? parts[2] : ""
    scale = length(frac_part) - exp_val
    digits = int_part * frac_part
    digits == "" && throw(PostgresInterfaceError("invalid numeric text"))
    coeff = parse(BigInt, digits)
    if scale < 0
        coeff *= big(10) ^ (-scale)
        scale = 0
    end
    return (coeff=sign * coeff, scale=scale)
end

function parse_interval_time(token::AbstractString)
    sign = startswith(token, "-") ? -1 : 1
    token = startswith(token, "-") || startswith(token, "+") ? token[2:end] : token
    parts = split(token, ':')
    length(parts) == 3 || return Dates.Period[]
    hours = sign * parse(Int, parts[1])
    minutes = sign * parse(Int, parts[2])
    seconds_part = parts[3]
    seconds = 0
    milliseconds = 0
    microseconds = 0
    if occursin('.', seconds_part)
        whole, frac = split(seconds_part, '.'; limit=2)
        seconds = parse(Int, whole)
        fs = frac[1:min(end, 6)]
        fraction_us = parse(Int, fs) * 10^(6 - length(fs))
        milliseconds, microseconds = divrem(fraction_us, 1_000)
    else
        seconds = parse(Int, seconds_part)
    end
    periods = Dates.Period[]
    hours != 0 && push!(periods, Dates.Hour(hours))
    minutes != 0 && push!(periods, Dates.Minute(minutes))
    seconds != 0 && push!(periods, Dates.Second(sign * seconds))
    milliseconds != 0 && push!(periods, Dates.Millisecond(sign * milliseconds))
    microseconds != 0 && push!(periods, Dates.Microsecond(sign * microseconds))
    return periods
end

@noinline _reject_interval(val::String) =
    throw(PostgresInterfaceError("unrecognized postgres interval \"$val\"; this driver requires IntervalStyle=postgres"))

function parse_interval(val::String)::Union{Dates.Period, Dates.CompoundPeriod}
    parsed = parse_interval_postgres(val)
    parsed === nothing || return parsed
    return parse_interval_general(val)
end

@inline _interval_digit(b::UInt8) = UInt8('0') <= b <= UInt8('9')

# Unsigned decimal digits starting at `i`: (value, index after them), or
# (-1, i) when there is no digit or the value could overflow Int.
@inline function _interval_digits(s, i::Int, n::Int)
    j = i
    v = 0
    while j <= n
        b = s[j]
        _interval_digit(b) || break
        v > (typemax(Int) - 9) ÷ 10 && return (-1, i)
        v = 10v + Int(b - UInt8('0'))
        j += 1
    end
    return j == i ? (-1, i) : (v, j)
end

# Whether the bytes s[i:k-1] are `word`, or `word` followed by an 's'.
@inline function _interval_unit(s, i::Int, k::Int, word::String)
    w = codeunits(word)
    len = k - i
    (len == length(w) || (len == length(w) + 1 && s[k-1] == UInt8('s'))) || return false
    for j in eachindex(w)
        s[i+j-1] == w[j] || return false
    end
    return true
end

# The text the server renders with IntervalStyle=postgres (EncodeInterval in
# PostgreSQL's datetime.c): optional "N year[s]", "N mon[s]" and "N day[s]"
# fields in that order, then an optional [+-]h:mm:ss[.ffffff] field, all
# separated by single spaces. One pass over the bytes, so no token vector,
# substrings or lowercased unit strings per value. Returns `nothing` for any
# other text, which `parse_interval_general` then handles exactly as before,
# errors included; for text this function accepts, it returns what that
# parser returns: the same periods, in the same order, of the same types.
function parse_interval_postgres(val::String)
    s = codeunits(val)
    n = length(s)
    n == 0 && return nothing
    years = months = days = 0
    hasyears = hasmonths = hasdays = false
    hours = minutes = seconds = milliseconds = microseconds = 0
    stage = 0 # the last unit read: 1 year, 2 mon, 3 day
    i = 1
    while true
        neg = false
        b = s[i]
        if b == UInt8('-')
            neg = true
            i += 1
        elseif b == UInt8('+')
            i += 1
        end
        v, i = _interval_digits(s, i, n)
        (v < 0 || i > n) && return nothing
        if s[i] == UInt8(':')
            # the time field, always last
            sign = neg ? -1 : 1
            m, i = _interval_digits(s, i + 1, n)
            (m < 0 || i > n || s[i] != UInt8(':')) && return nothing
            sec, i = _interval_digits(s, i + 1, n)
            sec < 0 && return nothing
            fraction_us = 0
            if i <= n
                s[i] == UInt8('.') || return nothing
                i += 1
                ndigits = 0
                while i <= n
                    d = s[i]
                    _interval_digit(d) || return nothing
                    ndigits += 1
                    # digits past the sixth are below a microsecond; the
                    # general parser drops them too
                    ndigits <= 6 && (fraction_us = 10fraction_us + Int(d - UInt8('0')))
                    i += 1
                end
                ndigits == 0 && return nothing
                for _ in ndigits+1:6
                    fraction_us *= 10
                end
            end
            hours = sign * v
            minutes = sign * m
            seconds = sign * sec
            ms, us = divrem(fraction_us, 1_000)
            milliseconds = sign * ms
            microseconds = sign * us
            break
        end
        s[i] == UInt8(' ') || return nothing
        i += 1
        k = i
        while k <= n && s[k] != UInt8(' ')
            k += 1
        end
        amount = neg ? -v : v
        if stage < 1 && _interval_unit(s, i, k, "year")
            years, hasyears, stage = amount, true, 1
        elseif stage < 2 && _interval_unit(s, i, k, "mon")
            months, hasmonths, stage = amount, true, 2
        elseif stage < 3 && _interval_unit(s, i, k, "day")
            days, hasdays, stage = amount, true, 3
        else
            return nothing
        end
        k > n && break
        i = k + 1
        i > n && return nothing
    end
    count = Int(hasyears) + Int(hasmonths) + Int(hasdays) + Int(hours != 0) + Int(minutes != 0) +
        Int(seconds != 0) + Int(milliseconds != 0) + Int(microseconds != 0)
    # only a time field, of zeros: the genuine zero interval
    count == 0 && return Dates.Millisecond(0)
    if count == 1
        hasyears && return Dates.Year(years)
        hasmonths && return Dates.Month(months)
        hasdays && return Dates.Day(days)
        hours != 0 && return Dates.Hour(hours)
        minutes != 0 && return Dates.Minute(minutes)
        seconds != 0 && return Dates.Second(seconds)
        milliseconds != 0 && return Dates.Millisecond(milliseconds)
        return Dates.Microsecond(microseconds)
    end
    # Fill an empty CompoundPeriod in place instead of passing the units to its
    # constructor. The constructor sorts and merges its periods through calls on
    # abstract `Period` values, which a `--trim=safe` build cannot resolve, and
    # these units are already unique, in descending order, with zeros omitted.
    cp = Dates.CompoundPeriod()
    periods = Dates.periods(cp)
    resize!(periods, count)
    j = 0
    hasyears && (periods[j += 1] = Dates.Year(years))
    hasmonths && (periods[j += 1] = Dates.Month(months))
    hasdays && (periods[j += 1] = Dates.Day(days))
    hours != 0 && (periods[j += 1] = Dates.Hour(hours))
    minutes != 0 && (periods[j += 1] = Dates.Minute(minutes))
    seconds != 0 && (periods[j += 1] = Dates.Second(seconds))
    milliseconds != 0 && (periods[j += 1] = Dates.Millisecond(milliseconds))
    microseconds != 0 && (periods[j += 1] = Dates.Microsecond(microseconds))
    return cp
end

function parse_interval_general(val::String)
    tokens = split(strip(val))
    periods = Dates.Period[]
    # whether any token was understood; distinguishes a real zero interval
    # ("00:00:00") from text in a style this parser can't read
    recognized = false
    i = 1
    while i <= length(tokens)
        token = tokens[i]
        if occursin(':', token)
            # a postgres time component is exactly h:m:s; anything else with a
            # colon comes from a different IntervalStyle
            count(isequal(':'), token) == 2 && (recognized = true)
            append!(periods, parse_interval_time(token))
            i += 1
            continue
        end
        i == length(tokens) && break
        amount = tryparse(Int, token)
        # a non-numeric token ("@", sql_standard year-month like "1-2") means a
        # different IntervalStyle; fail with the actionable error, not a raw
        # integer-parse failure
        amount === nothing && _reject_interval(val)
        unit = lowercase(tokens[i + 1])
        nbefore = length(periods)
        if startswith(unit, "year")
            push!(periods, Dates.Year(amount))
        elseif startswith(unit, "mon")
            push!(periods, Dates.Month(amount))
        elseif startswith(unit, "day")
            push!(periods, Dates.Day(amount))
        elseif startswith(unit, "hour")
            push!(periods, Dates.Hour(amount))
        elseif startswith(unit, "min")
            push!(periods, Dates.Minute(amount))
        elseif startswith(unit, "sec")
            push!(periods, Dates.Second(amount))
        end
        # every understood unit pushes a period, so growth means this token
        # pair was genuinely matched
        length(periods) > nbefore && (recognized = true)
        i += 2
    end
    if isempty(periods)
        # a genuine zero interval renders as "00:00:00"; anything else that
        # yielded no periods is a format this parser doesn't understand (a
        # mid-session `SET IntervalStyle` to sql_standard or iso_8601), and
        # silently returning zero would be wrong data
        recognized || _reject_interval(val)
        return Dates.Millisecond(0)
    end
    length(periods) == 1 && return only(periods)
    # As in `parse_interval_postgres`, fill an empty CompoundPeriod in place
    # rather than canonicalize through its constructor: PostgreSQL emits unique
    # units in descending order with zeros omitted.
    cp = Dates.CompoundPeriod()
    append!(Dates.periods(cp), periods)
    return cp
end

function split_range_values(val::String)
    code = codeunits(val)
    pos = 0
    in_quotes = false
    escaped = false
    for i in 1:length(code)
        c = code[i]
        if escaped
            escaped = false
        elseif in_quotes && c == UInt8('\\')
            escaped = true
        elseif c == UInt8('"')
            in_quotes = !in_quotes
        elseif c == UInt8(',') && !in_quotes
            pos = i
            break
        end
    end
    pos == 0 && return val, ""
    left = pos == 1 ? "" : String(code[1:pos - 1])
    right = pos == length(code) ? "" : String(code[pos + 1:end])
    return left, right
end

# A range bound is quoted whenever it contains whitespace, a comma, a quote, a
# backslash or a bracket — which every timestamp bound does. The quotes and
# their backslash escapes have to come off before the element parser sees it.
function unquote_range_bound(token::String)
    cu = codeunits(token)
    (length(cu) >= 2 && cu[1] == UInt8('"') && cu[end] == UInt8('"')) || return token
    out = IOBuffer()
    i = 2
    last = length(cu) - 1
    while i <= last
        c = cu[i]
        if c == UInt8('\\') && i < last
            i += 1
            write(out, cu[i])
        elseif c == UInt8('"') && i < last && cu[i + 1] == UInt8('"')
            write(out, UInt8('"'))
            i += 1
        else
            write(out, c)
        end
        i += 1
    end
    return String(take!(out))
end

function parse_range_value(token::String, typeId::Int, registry::Dict{Int, TypeInfo})
    token == "" && return missing
    return parse_value(typeId, unquote_range_bound(token), registry)
end

# construct over the standard range element types explicitly: PostgresRange{T}
# from a runtime `julia_type` field is a runtime apply_type under --trim
@noinline function _make_range(::Type{T}, @nospecialize(lower), @nospecialize(upper), li::Bool, ui::Bool, empty::Bool) where {T}
    l = lower === missing ? missing : (lower::T)
    u = upper === missing ? missing : (upper::T)
    return PostgresRange{T}(l, u, li, ui, empty)
end

function _range_typed(@nospecialize(T), @nospecialize(lower), @nospecialize(upper), li::Bool, ui::Bool, empty::Bool)
    T === Int32 && return _make_range(Int32, lower, upper, li, ui, empty)
    T === Int64 && return _make_range(Int64, lower, upper, li, ui, empty)
    T === Float64 && return _make_range(Float64, lower, upper, li, ui, empty)
    T === NumericValue && return _make_range(NumericValue, lower, upper, li, ui, empty)
    T === Date && return _make_range(Date, lower, upper, li, ui, empty)
    T === PGTimestamp && return _make_range(PGTimestamp, lower, upper, li, ui, empty)
    T === DateTime && return _make_range(DateTime, lower, upper, li, ui, empty)
    throw(PostgresInterfaceError("no trim-safe range constructor registered for this element type; " *
                                 "register a parser function for the range type"))
end

function parse_range(val::String, typeId::Int, registry::Dict{Int, TypeInfo})
    T = type_info(registry, typeId).julia_type
    lowercase(val) == "empty" && return _range_typed(T, missing, missing, false, false, true)
    lower_inclusive = val[1] == '['
    upper_inclusive = val[end] == ']'
    # the brackets are ASCII but the bounds may not be: slice by character
    # index, or a bound ending in a multibyte character throws StringIndexError
    inner = val[2:prevind(val, lastindex(val))]
    left, right = split_range_values(inner)
    lower = parse_range_value(left, typeId, registry)
    upper = parse_range_value(right, typeId, registry)
    return _range_typed(T, lower, upper, lower_inclusive, upper_inclusive, false)
end

# Range parsing for an element type discovered at registration time
# (`register_range!`). The builtin registry keeps using `parse_range`'s fixed
# dispatch, which is what stays resolvable under `--trim`; this path is only
# reachable once a user registers a range type at runtime.
function parse_range_of(::Type{T}, val::String, typeId::Int, registry::Dict{Int, TypeInfo}) where {T}
    lowercase(val) == "empty" && return PostgresRange{T}(missing, missing, false, false, true)
    lower_inclusive = val[1] == '['
    upper_inclusive = val[end] == ']'
    # character slicing, as in parse_range: bounds may end in multibyte text
    left, right = split_range_values(val[2:prevind(val, lastindex(val))])
    lower = parse_range_value(left, typeId, registry)
    upper = parse_range_value(right, typeId, registry)
    l = lower === missing ? missing : convert(T, lower)
    u = upper === missing ? missing : convert(T, upper)
    return PostgresRange{T}(l, u, lower_inclusive, upper_inclusive, false)
end

parse_array_scalar(typeId::Int, registry::Dict{Int, TypeInfo}, value::Missing) = missing
parse_array_scalar(typeId::Int, registry::Dict{Int, TypeInfo}, value::AbstractString) = parse_value(typeId, String(value), registry)
# explicit two-level walk: the self-recursive AbstractVector method is an
# unresolved invoke under --trim; deeper nesting throws (register a parser
# function for exotic multidimensional array types)
function parse_array_scalar(typeId::Int, registry::Dict{Int, TypeInfo}, value::AbstractVector)
    return Any[v === missing ? missing :
               v isa String ? parse_value(typeId, v, registry) :
               v isa SubString{String} ? parse_value(typeId, String(v), registry) :
               v isa Vector{Any} ? _parse_array_level2(typeId, registry, v) :
               v isa Vector{String} ? _parse_array_level2(typeId, registry, v) :
               v isa Vector{Union{Missing, String}} ? _parse_array_level2(typeId, registry, v) :
               v
               for v in value]
end
function _parse_array_level2(typeId::Int, registry::Dict{Int, TypeInfo},
                             value::Union{Vector{Any}, Vector{String}, Vector{Union{Missing, String}}})
    return Any[v === missing ? missing :
               v isa String ? parse_value(typeId, v, registry) :
               v isa SubString{String} ? parse_value(typeId, String(v), registry) :
               v isa AbstractVector ? throw(PostgresInterfaceError("arrays nested deeper than two dimensions are not supported on the untyped parse path")) :
               v
               for v in value]
end

function parse_array_by_oid(val::String, typeId::Int, registry::Dict{Int, TypeInfo})
    parsed = parse_array(val, String)
    return parse_array_scalar(typeId, registry, parsed)
end

@noinline invalid_composite() = throw(PostgresInterfaceError("invalid postgres composite value"))

function parse_composite_fields(val::String)
    code = codeunits(val)
    n = length(code)
    (n >= 2 && code[1] == UInt8('(') && code[n] == UInt8(')')) || invalid_composite()
    pos = 2
    fields = Vector{Union{String, Missing}}()
    # Even "()" contains one NULL field. The registered field count resolves
    # the otherwise ambiguous zero-column composite representation.
    while true
        buf = UInt8[]
        quoted = false
        in_quotes = false
        while pos < n
            c = code[pos]
            if c == UInt8('\\')
                pos += 1
                pos < n || invalid_composite()
                push!(buf, code[pos])
            elseif c == UInt8('"')
                quoted = true
                if in_quotes && pos + 1 < n && code[pos + 1] == UInt8('"')
                    push!(buf, c)
                    pos += 1
                else
                    in_quotes = !in_quotes
                end
            elseif !in_quotes && c == UInt8(',')
                break
            elseif !in_quotes && (c == UInt8('(') || c == UInt8(')'))
                invalid_composite()
            else
                push!(buf, c)
            end
            pos += 1
        end
        in_quotes && invalid_composite()
        push!(fields, isempty(buf) && !quoted ? missing : String(buf))
        pos == n && return fields
        pos += 1 # comma; the next iteration also records a trailing NULL
    end
end

@inline function hexnibble(b::UInt8)
    if b >= UInt8('0') && b <= UInt8('9')
        return b - UInt8('0')
    elseif b >= UInt8('a') && b <= UInt8('f')
        return b - UInt8('a') + 0x0a
    elseif b >= UInt8('A') && b <= UInt8('F')
        return b - UInt8('A') + 0x0a
    end
    throw(ArgumentError("invalid hex digit in bytea"))
end

@inline function decode_bytea_escape(val::String)
    cu = codeunits(val)
    out = UInt8[]
    i = 1
    while i <= length(cu)
        b = cu[i]
        if b == UInt8('\\')
            if i == length(cu)
                push!(out, b)
                i += 1
                continue
            end
            b2 = cu[i + 1]
            if b2 == UInt8('\\')
                push!(out, UInt8('\\'))
                i += 2
                continue
            elseif b2 >= UInt8('0') && b2 <= UInt8('7')
                v = 0
                j = 0
                while j < 3 && i + 1 + j <= length(cu)
                    d = cu[i + 1 + j]
                    if d < UInt8('0') || d > UInt8('7')
                        break
                    end
                    v = (v << 3) + (d - UInt8('0'))
                    j += 1
                end
                push!(out, UInt8(v))
                i += 1 + j
                continue
            end
            push!(out, b2)
            i += 2
        else
            push!(out, b)
            i += 1
        end
    end
    return out
end

@inline function decode_bytea(val::String)
    cu = codeunits(val)
    if length(cu) >= 2 && cu[1] == UInt8('\\') && cu[2] == UInt8('x')
        hexlen = length(cu) - 2
        isodd(hexlen) && throw(ArgumentError("invalid bytea hex length"))
        out = Vector{UInt8}(undef, hexlen ÷ 2)
        i = 3
        j = 1
        while i <= length(cu)
            hi = hexnibble(cu[i])
            lo = hexnibble(cu[i + 1])
            out[j] = UInt8((hi << 4) | lo)
            i += 2
            j += 1
        end
        return out
    end
    return decode_bytea_escape(val)
end

function parse_boolean(val::Union{String, AbstractVector{UInt8}})
    bytes = val isa String ? codeunits(val) : val
    if length(bytes) == 1
        (bytes[1] == UInt8('t') || bytes[1] == UInt8('1')) && return true
        (bytes[1] == UInt8('f') || bytes[1] == UInt8('0')) && return false
    end
    throw(PostgresInterfaceError("postgres value cannot be represented as Bool; select multi-bit bit(n) values as text"))
end

# DataRow supplies contiguous, bounds-checked views. Copy only at the boundary
# where a parser or result needs an owned String. No value parse_value returns
# may keep a reference to the view's memory: makeresult reads every row of a
# result into the same buffer (ReusedRowBuffer).
const FieldBytes = SubArray{UInt8, 1, Vector{UInt8}, Tuple{UnitRange{Int}}, true}
_field_text(val::String) = val
_field_text(val::FieldBytes) = GC.@preserve val unsafe_string(pointer(val), length(val))

# Runs once per value. `===` on types is a pointer comparison, where `==` and
# `<:` are runtime calls, so the identity checks come first and the subtype
# checks only see types no identity check matched.
function parse_value(typeId::Int, val::Union{String, FieldBytes}, registry::Dict{Int, TypeInfo})
    info = type_info(registry, typeId)
    if info.parser !== nothing
        return info.parser(_field_text(val), registry)
    end
    T = info.julia_type
    T === String && return _field_text(val)
    if T === Bool
        return parse_boolean(val)
    elseif T === Int16
        return Parsers.parse(Int16, val)
    elseif T === Int32
        return Parsers.parse(Int32, val)
    elseif T === Int64
        return Parsers.parse(Int64, val)
    elseif T === Cuint
        return Parsers.parse(Cuint, val)
    elseif T === Float32
        return Parsers.parse(Float32, val)
    elseif T === Float64
        return Parsers.parse(Float64, val)
    end
    # Text, lazy JSON and custom parsers own their bytes. Fixed-width scalar
    # decoders above can read directly from the row's bounded byte view.
    val = _field_text(val)
    if T === Char
        return pg_parse_char(val)
    elseif T === PGTimestamp
        return pg_parse_timestamp(val)
    elseif T === DateTime
        if typeId == 1184
            return parse_timestamptz(val)
        end
        return pg_parse_datetime(val)
    elseif T === UUID
        return UUID(val)
    elseif T === Date
        return pg_parse_date(val)
    elseif T === Time
        return pg_parse_time(val)
    elseif T === Vector{UInt8}
        return decode_bytea(val)
    elseif T === JSONType
        return JSON.lazy(val)
    elseif T === Vector{String}
        return parse_array(val, String)
    elseif T === Vector{Int16}
        return parse_array(val, Int16)
    elseif T === Vector{Int32}
        return parse_array(val, Int32)
    elseif T === Vector{Int64}
        return parse_array(val, Int64)
    elseif T === Vector{Float32}
        return parse_array(val, Float32)
    elseif T === Vector{Float64}
        return parse_array(val, Float64)
    elseif T === Vector{Bool}
        return parse_array(val, Bool)
    elseif T <: Number || T <: Dates.TimeType
        # custom numeric/time registrations must supply a parser function: a
        # runtime-Type Parsers.parse here is unresolvable under --trim
        throw(PostgresInterfaceError("no parser registered for this type; pass a parser function when registering the type"))
    elseif T <: AbstractVector
        return parse_array(val, String)
    end
    return val
end

@inline function applycast(f, name, typeId, val, registry::Dict{Int, TypeInfo})
    f(name, parse_value(typeId, val, registry))
    return
end

# Typed fields can require a wider range than the default OID mapping. Defer
# decoding until StructUtils supplies the declared field type. Other targets,
# including Any and registered composites, retain the OID parser behavior.
struct FieldValue{V}
    text::V
    oid::Int
    registry::Dict{Int, TypeInfo}
end

const WireFieldScalar = Union{Durations.Timestamp, DataDecimals.AbstractDecimal, DateTime}
_wire_field(::Type{T}) where {T} = T <: Union{Missing, WireFieldScalar}
_wire_field(::Type{<:AbstractVector{T}}) where {T} = T <: WireFieldScalar

_field_source(::AbstractPostgresStyle, ::Type{T}, v::FieldValue) where {T} =
    _wire_field(T) ? _field_text(v.text) : parse_value(v.oid, v.text, v.registry)

# With the default style, fields of these types (and enums) are lifted from the
# column text, so typed reads infer and compile under `--trim`; `parse_value`
# returns `Any`. Other field types, general unions, and custom styles (whose
# lifts expect decoded values) keep the OID decoder.
const TextField = Union{String, Symbol, Bool, Char, Int8, Int16, Int32, Int64, Cuint, Float32, Float64,
    Date, Time, DateTime, UUID, Vector{UInt8}, JSONType, Vector{String}, Vector{Int16}, Vector{Int32},
    Vector{Int64}, Vector{Float32}, Vector{Float64}, Vector{Bool}, Vector{Date}, Vector{Time},
    Vector{DateTime}, Vector{UUID}, Vector{Char}}
_text_field(::Type{S}) where {S} = S === IntervalType || (S !== Union{} && !(S isa Union) && (S <: Union{TextField, Enum} || _wire_field(S)))

function _field_source(::PostgresStyle, ::Type{T}, v::FieldValue) where {T}
    S = Base.nonnothingtype(Base.nonmissingtype(T))
    _text_field(S) || return parse_value(v.oid, v.text, v.registry)
    info = get(v.registry, v.oid, nothing)
    if !_wire_field(S) && info !== nothing && info.parser !== nothing && info.julia_type <: S
        # a parser registered for this column still applies when it produces
        # the field's type (timestamps and decimals always parse the text)
        x = info.parser(_field_text(v.text), v.registry)
        x isa S && return x
    end
    text = _field_text(v.text)
    # Parse float columns at their own precision, then convert: large values
    # print in exponent form ("1e+15"), and float4 widened to Float64 keeps its
    # Float32 value.
    if S <: Union{Signed, Unsigned, AbstractFloat}
        v.oid == 700 && return convert(S, Parsers.parse(Float32, text))
        v.oid == 701 && return convert(S, Parsers.parse(Float64, text))
    elseif S <: Union{Vector{<:Signed}, Vector{<:Unsigned}, Vector{<:AbstractFloat}}
        v.oid == 1021 && return convert(S, parse_array(text, Float32)::Vector{Float32})
        v.oid == 1022 && return convert(S, parse_array(text, Float64)::Vector{Float64})
        # the Vector{UInt8} lift decodes bytea text; other arrays convert by element
        S === Vector{UInt8} && v.oid != 17 && info !== nothing && info.julia_type <: AbstractVector &&
            return convert(S, parse_array(text, Int64)::Vector{Int64})
    end
    return text
end
StructUtils.make(st::AbstractPostgresStyle, ::Type{T}, v::FieldValue) where {T} = StructUtils.make(st, T, _field_source(st, T, v))
StructUtils.make(st::AbstractPostgresStyle, ::Type{T}, v::FieldValue, tags) where {T} = StructUtils.make(st, T, _field_source(st, T, v), tags)

@static if isdefined(StructUtils, :InterpClosure) && isdefined(StructUtils, :HotStructClosure)
    @inline function applycast(f::Union{StructUtils.InterpClosure, StructUtils.HotStructClosure}, name, typeId, val, registry::Dict{Int, TypeInfo})
        f(name, FieldValue(val, typeId, registry))
        return
    end
end

@static if isdefined(StructUtils, :StructClosure)
    @inline function applycast(f::StructUtils.StructClosure, name, typeId, val, registry::Dict{Int, TypeInfo})
        f(name, FieldValue(val, typeId, registry))
        return
    end
end

@static if isdefined(StructUtils, :FieldSink)
    @inline function applycast(f::StructUtils.FieldSink, name, typeId, val, registry::Dict{Int, TypeInfo})
        f(name, FieldValue(val, typeId, registry))
        return
    end
end

@inline function applycast(f::StructUtils.TupleClosure, name, typeId, val, registry::Dict{Int, TypeInfo})
    f(name, FieldValue(val, typeId, registry))
    return
end

StructUtils.lift(::AbstractPostgresStyle, ::Type{Int8}, s::String) = pg_parse_integer(Int8, s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Bool}, s::String) = parse_boolean(s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Char}, s::String) = pg_parse_char(s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Int16}, s::String) = pg_parse_integer(Int16, s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Int32}, s::String) = pg_parse_integer(Int32, s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Int64}, s::String) = pg_parse_integer(Int64, s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Cuint}, s::String) = pg_parse_integer(Cuint, s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Float32}, s::String) = Parsers.parse(Float32, s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Float64}, s::String) = Parsers.parse(Float64, s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Date}, s::String) = pg_parse_date_any(s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Time}, s::String) = pg_parse_time_any(s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{DateTime}, s::String) = pg_parse_datetime_any(s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{UUID}, s::String) = UUID(s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{IntervalType}, s::String) = parse_interval(s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Vector{UInt8}}, s::String) = decode_bytea(s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{JSONType}, s::String) = JSON.lazy(s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Vector{String}}, s::String) = parse_array(s, String), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Vector{Int16}}, s::String) = parse_array(s, Int16), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Vector{Int32}}, s::String) = parse_array(s, Int32), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Vector{Int64}}, s::String) = parse_array(s, Int64), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Vector{Float32}}, s::String) = parse_array(s, Float32), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Vector{Float64}}, s::String) = parse_array(s, Float64), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Vector{Bool}}, s::String) = parse_array(s, Bool), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Vector{Date}}, s::String) = parse_array(s, Date), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Vector{Time}}, s::String) = parse_array(s, Time), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Vector{DateTime}}, s::String) = parse_array(s, DateTime), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Vector{UUID}}, s::String) = parse_array(s, UUID), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Vector{Char}}, s::String) = parse_array(s, Char), nothing

# For array-typed fields the generic `make` takes its arraylike branch (applyeach
# over the source) before consulting lifts — but our source is the wire STRING,
# which must be parsed, not iterated. Route (String source → AbstractVector target)
# through the lifts above.
StructUtils.make(st::AbstractPostgresStyle, ::Type{T}, s::String) where {T <: AbstractVector} = StructUtils.lift(st, T, s)
StructUtils.make(st::AbstractPostgresStyle, ::Type{T}, s::String, tags) where {T <: AbstractVector} = StructUtils.lift(st, T, s)

StructUtils.structlike(::AbstractPostgresStyle, ::Type{<:Durations.Timestamp}) = false
StructUtils.lift(::AbstractPostgresStyle, ::Type{T}, s::String) where {T<:Durations.Timestamp} = pg_parse_timestamp(s, T), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Vector{T}}, s::String) where {T<:Durations.Timestamp} = parse_array(s, T), nothing

StructUtils.lift(::AbstractPostgresStyle, ::Type{T}, s::String) where {T<:DataDecimals.AbstractDecimal} = parse_decimal(T, s), nothing
StructUtils.lift(::AbstractPostgresStyle, ::Type{Vector{T}}, s::String) where {T<:DataDecimals.AbstractDecimal} = parse_array(s, T), nothing
