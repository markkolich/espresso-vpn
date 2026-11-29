// Formatting for numbers the front end gets raw (the live chart's), the way the server formats
// everything else (espresso.components.views.Formats).

// A rate in bits per second, as network speeds are given.
export function rate(bitsPerSecond) {
  if (bitsPerSecond >= 1_000_000) {
    return `${(bitsPerSecond / 1_000_000).toFixed(1)} Mbit/s`;
  }
  if (bitsPerSecond >= 1_000) {
    return `${(bitsPerSecond / 1_000).toFixed(0)} kbit/s`;
  }
  return `${bitsPerSecond} bit/s`;
}
