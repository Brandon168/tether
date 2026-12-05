import Foundation

/// The blank-screen probe (the feed-blank pattern, docs/agents/app-health-probes.md): when a screen is shown and still blank one beat
/// later, one diagnostic `{event: "blank-screen", at, ms}` goes to the outbox. `screenShown()` arms the beat, `screenHidden()` cancels
/// it, and the gate (one per event per 10 minutes, 12 a day) decides inside the beat. The app says what blank means for its screen.
/// Nothing on screen is read or sent: the probe sends only the event, its time and the beat.
@MainActor public final class BlankScreenProbe {
  public static let event = "blank-screen"
  public static let beat: Duration = .seconds(5)

  private let outbox: MetricsOutbox
  private let gate: ProbeGate
  private let beats: ProbeBeats
  private let isBlank: @MainActor @Sendable () -> Bool

  /// `beats` is built in the body: a default argument runs outside the main actor, which Swift 5 mode rejects (Tether's build).
  public init(outbox: MetricsOutbox, gate: ProbeGate, beats: ProbeBeats? = nil, isBlank: @escaping @MainActor @Sendable () -> Bool) {
    self.outbox = outbox
    self.gate = gate
    self.beats = beats ?? ProbeBeats()
    self.isBlank = isBlank
  }

  /// The screen came up: arms one beat (a second call while it is armed changes nothing).
  public func screenShown() {
    let outbox = self.outbox, gate = self.gate
    beats.arm(Self.event, after: Self.beat, still: isBlank) {
      let now = Date.now
      guard gate.allow(Self.event, at: now), let json = HealthProbe.json(Self.event, at: now, fields: ["ms": .int(5000)]) else { return }
      Task {
        await outbox.save(kind: "diagnostic", json: json)
        await outbox.flush()
      }
    }
  }

  /// The screen went away: its beat, if armed, is cancelled.
  public func screenHidden() {
    beats.disarm(Self.event)
  }
}
