local owner = ARGV[1]
if ARGV[2] == 'release' then
    return redis.call('ZREM', KEYS[1], owner)
end
local time = redis.call('TIME')
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
local expires = redis.call('ZSCORE', KEYS[1], owner)
if not expires then return 0 end
if tonumber(expires) <= now then
    redis.call('ZREM', KEYS[1], owner)
    return 0
end
local ttl = tonumber(ARGV[3])
local renewed = math.max(tonumber(expires), now + ttl)
redis.call('ZADD', KEYS[1], renewed, owner)
local existing = redis.call('PTTL', KEYS[1])
if existing < renewed - now then redis.call('PEXPIRE', KEYS[1], renewed - now) end
local admitted = redis.call('ZSCORE', KEYS[2], ARGV[4])
if not admitted or tonumber(admitted) < renewed then
    redis.call('ZADD', KEYS[2], renewed, ARGV[4])
end
redis.call('PEXPIRE', KEYS[2], 86401000)
return 1
