import Foundation

/// The probe record (docs/agents/app-health-probes.md, "Record, iOS"): `{event, at (epoch seconds), ...fields}`. Fields are numbers,
/// booleans and tags only, the same allow-list as the Sev app's (SevCore HealthProbe) and the server's (metrics.ts `webProbePayload`):
/// a probe never carries message text, names, ids, URLs or error text.
public enum HealthProbe {
  /// A field's value: a number, a boolean or a tag. A tag that fails `isTag` is dropped when the record is built.
  public enum Value: Sendable, Equatable, ExpressibleByIntegerLiteral, ExpressibleByFloatLiteral, ExpressibleByBooleanLiteral,
    ExpressibleByStringLiteral {
    case int(Int)
    case num(Double)
    case bool(Bool)
    case tag(String)

    public init(integerLiteral v: Int) { self = .int(v) }
    public init(floatLiteral v: Double) { self = .num(v) }
    public init(booleanLiteral v: Bool) { self = .bool(v) }
    public init(stringLiteral v: String) { self = .tag(v) }
  }

  /// A tag: `^[a-z0-9._-]{1,40}$` (the server checks the same rule).
  public static func isTag(_ s: String) -> Bool {
    guard (1...40).contains(s.unicodeScalars.count) else { return false }
    return s.unicodeScalars.allSatisfy { c in
      (c >= "a" && c <= "z") || (c >= "0" && c <= "9") || c == "." || c == "_" || c == "-"
    }
  }

  /// The payload `{event, at, ...fields}`: finite numbers, booleans and tags kept, anything else dropped. A field may not overwrite
  /// `event` or `at`.
  public static func record(_ event: String, at: Date, fields: [String: Value]) -> [String: Any] {
    var out: [String: Any] = ["event": event, "at": at.timeIntervalSince1970]
    for (k, v) in fields where k != "event" && k != "at" {
      switch v {
      case .int(let i): out[k] = i
      case .num(let d) where d.isFinite: out[k] = d
      case .bool(let b): out[k] = b
      case .tag(let s) where isTag(s): out[k] = s
      default: break
      }
    }
    return out
  }

  /// `record` as JSON with sorted keys, the payload the outbox saves; nil for an event name that is not a tag.
  public static func json(_ event: String, at: Date, fields: [String: Value]) -> Data? {
    guard isTag(event) else { return nil }
    return try? JSONSerialization.data(withJSONObject: record(event, at: at, fields: fields), options: [.sortedKeys])
  }
}
