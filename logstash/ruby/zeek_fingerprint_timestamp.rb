# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.
# frozen_string_literal: true

require 'bigdecimal'
require 'time'

def register(params)
  @enabled = params['enabled'] == 'true'
end

# Canonicalize numeric epoch seconds and ISO 8601 timestamps to integer
# microseconds. Keep the original event field until the fingerprint filter.
def filter(event)
  return [event] unless @enabled

  raw = event.get('[zeek][ts]')
  return [event] unless raw.is_a?(String) || raw.is_a?(Numeric)

  text = raw.to_s
  return [event] if text.length > 128

  seconds = if text.match?(/T.*(?:Z|[+-][0-9]{2}:?[0-9]{2})\z/)
              Time.iso8601(text).to_r
            else
              BigDecimal(text)
            end
  # Preserve the existing missing-timestamp path; reject malformed and
  # out-of-range values without replacing the existing fingerprint input.
  return [event] unless seconds.finite? && !seconds.zero? && seconds.abs < 9_223_372_036_854

  event.set('[@metadata][zeek_fingerprint_ts_us]', (seconds * 1_000_000).round.to_s)
  [event]
rescue ArgumentError, TypeError, RangeError
  [event]
end
