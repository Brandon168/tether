import NetworkExtension
import SwiftUI

/// Settings > Debug (patch 0029): the speed test, the router's load test run on this iPhone.
struct DebugView: View {
    @ObservedObject private var runner = SpeedTestRunner.shared

    var body: some View {
        List {
            Section {
                Button {
                    Task { await runner.run() }
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(runner.running ? "Testing: \(runner.stage)" : "Speed test")
                        Text("Uses up to about 0.8 GB of cellular data")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .disabled(runner.running)
                .accessibilityIdentifier("debug.speedTest")
            } footer: {
                Text("Over cellular, as the router tests Tether: speed.cloudflare.com, 1 then 6 streams, 15 s each. iPhone is the app, Extension the VPN extension.")
            }

            if let at = runner.at {
                Section {
                    Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 8) {
                        GridRow {
                            Text("")
                            Text("1 stream").bold()
                            Text("6 streams").bold()
                        }
                        ForEach(SpeedTestRunner.Source.allCases, id: \.self) { source in
                            GridRow {
                                Text(source.rawValue).bold()
                                ForEach(SpeedTest.streamCounts, id: \.self) { n in
                                    cell(runner.results[SpeedTestRunner.Key(source: source, streams: n)])
                                }
                            }
                        }
                    }
                    .font(.subheadline)
                    .accessibilityIdentifier("debug.results")
                } footer: {
                    Text(at.formatted(date: .abbreviated, time: .standard))
                }
            }
        }
        .navigationTitle("Debug")
    }

    @ViewBuilder
    private func cell(_ cell: SpeedTestRunner.Cell?) -> some View {
        switch cell {
        case nil:
            Text(runner.running ? "…" : "")
        case .notAvailable:
            Text("n/a").foregroundStyle(.secondary)
        case .done(let result):
            VStack(alignment: .leading) {
                Text(result.ok == 0 ? "failed" : String(format: "%.1f Mbit/s", result.mbps))
                Text(String(format: "%.0f MB", result.megabytes)).foregroundStyle(.secondary)
                if let error = result.error {
                    Text(error).font(.caption2).foregroundStyle(.red).lineLimit(2)
                }
            }
        }
    }
}

/// Runs the four tests in turn and keeps the last results while the app runs.
@MainActor
final class SpeedTestRunner: ObservableObject {
    static let shared = SpeedTestRunner()

    enum Source: String, CaseIterable { case iPhone, Extension }
    struct Key: Hashable { var source: Source; var streams: Int }
    enum Cell { case notAvailable, done(SpeedTest.Result) }

    @Published private(set) var running = false
    @Published private(set) var stage = ""
    @Published private(set) var results: [Key: Cell] = [:]
    @Published private(set) var at: Date?

    private var waiting: (id: String, resume: (SpeedTest.Result?) -> Void)?

    private init() {
        ExtensionChannel.observe(SpeedTest.done) {
            MainActor.assumeIsolated { SpeedTestRunner.shared.fileAnswered() }
        }
    }

    func run() async {
        guard !running else { return }
        running = true
        results = [:]
        at = Date()
        defer { running = false; stage = "" }
        for n in SpeedTest.streamCounts {
            stage = "iPhone, \(n == 1 ? "1 stream" : "\(n) streams")"
            results[Key(source: .iPhone, streams: n)] = .done(await SpeedTest.run(streams: n, source: "iPhone"))
        }
        guard let session = await extensionSession() else {
            for n in SpeedTest.streamCounts { results[Key(source: .Extension, streams: n)] = .notAvailable }
            SpeedTest.log("speedtest: Extension: n/a, not running")
            return
        }
        for n in SpeedTest.streamCounts {
            stage = "Extension, \(n == 1 ? "1 stream" : "\(n) streams")"
            if let result = await ask(session, streams: n) {
                results[Key(source: .Extension, streams: n)] = .done(result)
            } else {
                results[Key(source: .Extension, streams: n)] = .notAvailable
                SpeedTest.log("speedtest: Extension \(n) streams: no answer")
            }
        }
    }

    /// The running VPN extension's session, nil when it isn't running (App mode).
    private func extensionSession() async -> NETunnelProviderSession? {
        guard let manager = try? await NETunnelProviderManager.loadAllFromPreferences().first,
              manager.connection.status == .connected else { return nil }
        return manager.connection as? NETunnelProviderSession
    }

    /// One run in the extension: its reply or its file, whichever comes first, nil after 60 s.
    private func ask(_ session: NETunnelProviderSession, streams: Int) async -> SpeedTest.Result? {
        let id = UUID().uuidString
        guard let message = try? JSONEncoder().encode(SpeedTest.Request(streams: streams, id: id)) else { return nil }
        return await withCheckedContinuation { continuation in
            waiting = (id, { continuation.resume(returning: $0) })
            do {
                try session.sendProviderMessage(message) { data in
                    let result = data.flatMap { try? JSONDecoder().decode(SpeedTest.Result.self, from: $0) }
                    guard let result else { return } // the file may still come
                    DispatchQueue.main.async { MainActor.assumeIsolated { self.answer(id, result) } }
                }
            } catch {
                SpeedTest.log("speedtest: Extension: \(error)")
                answer(id, nil)
                return
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 60) { MainActor.assumeIsolated { self.answer(id, nil) } }
        }
    }

    private func fileAnswered() {
        guard let id = waiting?.id, let data = SpeedTest.resultFile.flatMap({ try? Data(contentsOf: $0) }),
              let result = try? JSONDecoder().decode(SpeedTest.Result.self, from: data), result.id == id else { return }
        answer(id, result)
    }

    /// The first answer for `id` wins; the rest find nothing waiting. A timeout reads the file once more.
    private func answer(_ id: String, _ result: SpeedTest.Result?) {
        guard let waiting, waiting.id == id else { return }
        self.waiting = nil
        waiting.resume(result ?? SpeedTest.resultFile.flatMap { try? Data(contentsOf: $0) }
            .flatMap { try? JSONDecoder().decode(SpeedTest.Result.self, from: $0) }
            .flatMap { $0.id == id ? $0 : nil })
    }
}
