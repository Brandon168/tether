#if canImport(MetricKit)
import Foundation
import MetricKit

/// MetricKit's payloads into the outbox (the Sev app's FieldMetrics, lifted). `start()` subscribes at launch: MetricKit then delivers
/// what is pending (about daily; diagnostics sooner). `pastPayloads` is read once too, so a fresh launch can send the last day's
/// payloads without waiting for the next delivery. A metric payload is sent once: its `timeStampEnd` is kept (UserDefaults, the newest
/// 60), and a payload whose end is already kept is skipped. Payloads are turned into Sendable values before they cross into a task.
public final class MetricKitCollector: NSObject, MXMetricManagerSubscriber, Sendable {
  private static let seenKey = "AppHealth.metricPayloadEnds"
  private let outbox: MetricsOutbox

  public init(outbox: MetricsOutbox) {
    self.outbox = outbox
    super.init()
  }

  /// Subscribes once, at launch, and takes what MetricKit already has.
  public func start() {
    MXMetricManager.shared.add(self)
    let past = MXMetricManager.shared.pastPayloads.map { (key: Self.key($0.timeStampEnd), json: $0.jsonRepresentation()) }
    Task { await self.take(past) }
  }

  public func didReceive(_ payloads: [MXMetricPayload]) {
    let items = payloads.map { (key: Self.key($0.timeStampEnd), json: $0.jsonRepresentation()) }
    Task { await self.take(items) }
  }

  public func didReceive(_ payloads: [MXDiagnosticPayload]) {
    let jsons = payloads.map { $0.jsonRepresentation() }
    let outbox = self.outbox
    Task {
      for json in jsons { await outbox.save(kind: "diagnostic", json: json) }
      await outbox.flush()
    }
  }

  private static func key(_ end: Date) -> String { String(Int(end.timeIntervalSince1970)) }

  /// Saves the payloads not seen before, then one pass.
  private func take(_ items: [(key: String, json: Data)]) async {
    let defaults = UserDefaults.standard
    var seen = Set(defaults.stringArray(forKey: Self.seenKey) ?? [])
    for item in items where !seen.contains(item.key) {
      seen.insert(item.key)
      await outbox.save(kind: "metric", json: item.json)
    }
    defaults.set(Array(seen.sorted().suffix(60)), forKey: Self.seenKey)
    await outbox.flush()
  }
}
#endif
