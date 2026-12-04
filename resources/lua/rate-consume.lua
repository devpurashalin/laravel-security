local time = redis.call('TIME')
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
local previousTime = tonumber(redis.call('HGET', KEYS[2], 'last') or '0')
now = math.max(now, previousTime)
local subject = ARGV[1]
local windows = cjson.decode(ARGV[2])
local capacity = tonumber(ARGV[3])
local maximum = tonumber(ARGV[4])
local concurrency = tonumber(ARGV[5])
local lease = tonumber(ARGV[6])
local owner = ARGV[7]
local ttl = tonumber(ARGV[8])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
if not redis.call('ZSCORE', KEYS[1], subject) and redis.call('ZCARD', KEYS[1]) >= capacity then
    local earliest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
    return {0, math.max(1, math.ceil((tonumber(earliest[2]) - now) / 1000)), 0, 'capacity'}
end
local previous = redis.call('HGET', KEYS[2], 'fixed')
previous = previous and cjson.decode(previous) or {}
local fixed = {}
local retry = 0
local remaining = 2147483647
local longest = 0
for _, window in ipairs(windows) do
    local duration = window.seconds * 1000
    local count
    if window.algorithm == 'fixed' then
        local start = math.floor(now / duration) * duration
        local old = previous[tostring(window.seconds)]
        count = old and old.start == start and old.count or 0
        fixed[tostring(window.seconds)] = {start = start, count = count}
        if count >= window.limit then retry = math.max(retry, start + duration - now) end
    else
        longest = math.max(longest, duration)
        count = redis.call('ZCOUNT', KEYS[3], '(' .. tostring(now - duration), '+inf')
        if count >= window.limit then
            local oldest = redis.call('ZRANGEBYSCORE', KEYS[3], '(' .. tostring(now - duration), '+inf', 'WITHSCORES', 'LIMIT', count - window.limit, 1)
            retry = math.max(retry, tonumber(oldest[2]) + duration - now)
        end
    end
    remaining = math.min(remaining, math.max(0, window.limit - count - 1))
end
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now - longest)
if longest > 0 and redis.call('ZCARD', KEYS[3]) >= maximum then
    local oldest = redis.call('ZRANGE', KEYS[3], 0, 0, 'WITHSCORES')
    retry = math.max(retry, tonumber(oldest[2]) + longest - now)
end
redis.call('ZREMRANGEBYSCORE', KEYS[4], '-inf', now)
if concurrency > 0 then
    local count = redis.call('ZCARD', KEYS[4])
    remaining = math.min(remaining, math.max(0, concurrency - count - 1))
    if count >= concurrency then
        local oldest = redis.call('ZRANGE', KEYS[4], 0, 0, 'WITHSCORES')
        retry = math.max(retry, tonumber(oldest[2]) - now)
    end
end
redis.call('ZADD', KEYS[1], now + ttl, subject)
redis.call('PEXPIRE', KEYS[1], 86401000)
if retry > 0 then
    return {0, math.max(1, math.ceil(retry / 1000)), 0, 'budget'}
end
for _, counter in pairs(fixed) do counter.count = counter.count + 1 end
redis.call('HSET', KEYS[2], 'fixed', cjson.encode(fixed), 'last', now)
redis.call('PEXPIRE', KEYS[2], ttl)
if longest > 0 then
    redis.call('ZADD', KEYS[3], now, owner)
    redis.call('PEXPIRE', KEYS[3], ttl)
end
if concurrency > 0 then
    redis.call('ZADD', KEYS[4], now + lease, owner)
    redis.call('PEXPIRE', KEYS[4], ttl)
end
if remaining == 2147483647 then remaining = 0 end
return {1, 0, remaining, 'budget'}
