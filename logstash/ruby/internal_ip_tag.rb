def concurrency
  :shared
end

require 'ipaddr'
require 'lru_reredux'

def register(params)
  @field = params["field"].to_s                               # e.g., "[source][ip]" or "[destination][ip]"
  @tag   = params["tag"].to_s                                 # e.g., "internal_source" or "internal_destination"
  @network_type_target = params["network_type_target"].to_s   # e.g., "[network][type]"

  _networks = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "255.255.255.255/32", "::/128", "::1/128", "100::/64", "2001:2::/48", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8"
  ]
  # Split IPv4 vs IPv6 CIDRs
  @internal_cidrs_ipv4 = []
  @internal_cidrs_ipv6 = []
  _networks.each do |n|
    ip = IPAddr.new(n)
    if ip.ipv4?
      @internal_cidrs_ipv4 << ip
    else
      @internal_cidrs_ipv6 << ip
    end
  end

  # Thread-safe LRU cache: key = IP string, value = boolean for internal
  @ip_cache = LruReredux::ThreadSafeCache.new(10000, true)
end


def filter(event)
  ip_str = event.get("#{@field}")
  return [event] unless ip_str

  internal, ip_class = @ip_cache.getset(ip_str) {
    begin
      ip_obj = IPAddr.new(ip_str)
      ip_obj = ip_obj.native if ip_obj.ipv4_mapped?
      ip_is_v6 = ip_obj.ipv6?
      cidrs_to_check = ip_is_v6 ? @internal_cidrs_ipv6 : @internal_cidrs_ipv4
      [cidrs_to_check.any? { |cidr| cidr.include?(ip_obj) }, ip_is_v6 ? "ipv6" : "ipv4"]
    rescue
      [ false, "" ]
    end
  }

  event.tag(@tag) if internal && !@tag.empty?
  event.set("#{@network_type_target}", ip_class) unless ip_class.empty? || @network_type_target.empty?

  [event]
end

