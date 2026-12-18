import Foundation
import Network
import os

/// The router's load test (~/assistant/scripts/tether-loadtest.sh), run on the iPhone itself, so its
/// own cellular speed compares like with like with Tether's (patch 0029). N parallel HTTPS GETs of
/// speed.cloudflare.com/__down?bytes=B, B = min(300 MB / N, 99 MB) (Cloudflare 403s at 100 MB),
/// each stopped at 15 s like curl's --max-time. Result: all bytes / the longest stream's time.
/// Network.framework with HTTP/1.1 by hand: URLSession can't be held to cellular and would use Wi-Fi.
/// Shared by the app and the VPN extension, which runs it on a provider message. Nothing here uses
/// the core, so it stays the same whatever server runs in the extension.
enum SpeedTest {
    static let host = "speed.cloudflare.com"
    static let total = 300_000_000
    static let perStream = 99_000_000
    static let limit: TimeInterval = 15
    /// The two runs per source: 1 stream, then 6.
    static let streamCounts = [1, 6]
    /// The Darwin notification the extension posts with a result in the shared folder, in case its
    /// provider message reply doesn't arrive (ExtensionChannel: replies never came in an old test).
    static let done = "com.vsvirskyi.phoneshare.speedtest"

    struct Result: Codable, Equatable {
        var streams: Int
        var bytes: Int
        var seconds: Double
        var ok: Int
        var error: String?
        var id: String?
        /// For status.json (patch 0030): the HTTP status, the start (ISO 8601) and this process's CPU time.
        var status: Int?
        var at: String?
        var cpuSeconds: Double?

        var mbps: Double { seconds > 0 ? Double(bytes) * 8 / seconds / 1e6 : 0 }
        var megabytes: Double { Double(bytes) / 1e6 }

        func line(_ source: String) -> String {
            let streamsText = streams == 1 ? "1 stream" : "\(streams) streams"
            return String(format: "speedtest: %@ %@: %.1f Mbit/s, %.1f MB in %.1f s, %d/%d ok", source, streamsText, mbps, megabytes, seconds, ok, streams)
                + (error.map { ", \($0)" } ?? "")
        }

        /// One cell of info.speedtest. cpuPercent: the process's CPU over the test, of one core.
        var summary: [String: Any] {
            func round(_ x: Double) -> Double { (x * 100).rounded() / 100 }
            var cell: [String: Any] = [
                "at": at ?? "", "streams": streams, "mbps": round(mbps), "mb": round(megabytes),
                "seconds": round(seconds), "ok": ok, "status": status ?? 0, "error": error ?? "",
            ]
            if let cpuSeconds {
                cell["cpuSeconds"] = round(cpuSeconds)
                cell["cpuPercent"] = seconds > 0 ? round(cpuSeconds / seconds * 100) : 0
            }
            return cell
        }
    }

    private static let logger = Logger(subsystem: "com.vsvirskyi.phoneshare", category: "speedtest")

    static func log(_ line: String) {
        logger.log("\(line, privacy: .public)")
    }

    /// One run over cellular, logged to Console as "speedtest: <source> ...".
    static func run(streams: Int, source: String) async -> Result {
        let streams = max(1, min(streams, 16))
        let bytes = min(total / streams, perStream)
        let started = Date(), cpuBefore = processCPU()
        let legs = await withTaskGroup(of: Leg.self) { group in
            for _ in 0..<streams {
                group.addTask { await Stream(bytes: bytes).run() }
            }
            var legs: [Leg] = []
            for await leg in group { legs.append(leg) }
            return legs
        }
        let result = Result(
            streams: streams,
            bytes: legs.reduce(0) { $0 + $1.bytes },
            seconds: legs.map(\.seconds).max() ?? 0,
            ok: legs.filter { $0.error == nil }.count,
            error: legs.compactMap(\.error).first,
            status: legs.compactMap(\.status).first,
            at: ISO8601DateFormatter().string(from: started),
            cpuSeconds: processCPU() - cpuBefore)
        log(result.line(source))
        save(result, source: source)
        return result
    }

    // MARK: status.json (patch 0030)

    /// The latest result per stream count, one file per source in the shared folder: the app writes
    /// iPhone's, the extension Extension's, and the extension shows both as info.speedtest.
    private static func savedFile(_ source: String) -> URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: ExtensionChannel.group)?
            .appendingPathComponent("tether-speedtest-\(source).json")
    }

    private static func saved(_ source: String) -> [String: Any]? {
        savedFile(source).flatMap { try? Data(contentsOf: $0) }
            .flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
    }

    private static func save(_ result: Result, source: String) {
        guard let url = savedFile(source) else { return }
        var cells = saved(source) ?? [:]
        cells[String(result.streams)] = result.summary
        if let data = try? JSONSerialization.data(withJSONObject: cells, options: [.sortedKeys]) {
            try? data.write(to: url, options: .atomic)
        }
    }

    /// info.speedtest: {"iPhone": {"1": cell, "6": cell}, "Extension": {...}}, sources never run left out.
    static var latest: [String: Any] {
        var out: [String: Any] = [:]
        for source in ["iPhone", "Extension"] { out[source] = saved(source) }
        return out
    }

    /// User plus system CPU time of this process, in seconds.
    private static func processCPU() -> Double {
        var usage = rusage()
        guard getrusage(RUSAGE_SELF, &usage) == 0 else { return 0 }
        func s(_ t: timeval) -> Double { Double(t.tv_sec) + Double(t.tv_usec) / 1e6 }
        return s(usage.ru_utime) + s(usage.ru_stime)
    }

    // MARK: The extension's side

    /// What the app sends the extension: a run with `streams`, `id` to match the answer.
    struct Request: Codable {
        var streams: Int
        var id: String
    }

    static var resultFile: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: ExtensionChannel.group)?
            .appendingPathComponent("tether-speedtest.json")
    }

    /// For NEPacketTunnelProvider.handleAppMessage. Answers both ways: the reply, and the shared
    /// file with a Darwin notification.
    static func handle(_ message: Data, reply: ((Data?) -> Void)?) -> Bool {
        guard let request = try? JSONDecoder().decode(Request.self, from: message),
              (1...16).contains(request.streams) else { return false }
        Task.detached {
            var result = await run(streams: request.streams, source: "Extension")
            result.id = request.id
            let data = try? JSONEncoder().encode(result)
            if let data, let url = resultFile { try? data.write(to: url, options: .atomic) }
            ExtensionChannel.post(done)
            reply?(data)
        }
        return true
    }

    // MARK: One stream

    fileprivate struct Leg {
        var bytes = 0
        var seconds: Double = 0
        var status: Int?
        var error: String?
    }

    /// One GET on its own connection, held to cellular. Its body is counted and dropped.
    private final class Stream: @unchecked Sendable {
        private let queue = DispatchQueue(label: "com.vsvirskyi.phoneshare.speedtest")
        private let connection: NWConnection
        private let request: Data
        private var started = DispatchTime.now()
        private var header = Data()
        private var headerDone = false
        private var expected: Int?
        private var status: Int?
        private var body = 0
        private var finished = false
        private var done: ((Leg) -> Void)?

        init(bytes: Int) {
            let tls = NWProtocolTLS.Options()
            sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "http/1.1")
            let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
            params.requiredInterfaceType = .cellular
            connection = NWConnection(host: NWEndpoint.Host(SpeedTest.host), port: 443, using: params)
            request = Data("GET /__down?bytes=\(bytes) HTTP/1.1\r\nHost: \(SpeedTest.host)\r\nUser-Agent: Tether-speedtest\r\nAccept: */*\r\nConnection: close\r\n\r\n".utf8)
        }

        func run() async -> Leg {
            await withCheckedContinuation { continuation in
                queue.async {
                    self.done = { continuation.resume(returning: $0) }
                    self.started = .now()
                    self.connection.stateUpdateHandler = { self.changed($0) }
                    self.connection.start(queue: self.queue)
                    self.queue.asyncAfter(deadline: .now() + SpeedTest.limit) { self.finish(nil) }
                }
            }
        }

        private func changed(_ state: NWConnection.State) {
            switch state {
            case .ready:
                connection.send(content: request, completion: .contentProcessed { error in
                    if let error { self.finish("send: \(error)") }
                })
                receive()
            case .waiting(let error):
                finish("no cellular: \(error)") // held to cellular, it waits rather than fails
            case .failed(let error):
                finish("\(error)")
            default:
                break
            }
        }

        private func receive() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { data, _, complete, error in
                if let data { self.take(data) }
                if self.finished { return }
                if let expected = self.expected, self.body >= expected {
                    self.finish(nil)
                } else if let error {
                    self.finish("\(error)")
                } else if complete {
                    self.finish(self.headerDone ? nil : "closed before a reply")
                } else {
                    self.receive()
                }
            }
        }

        private static let maxHeader = 16 * 1024

        private func take(_ data: Data) {
            guard !headerDone else {
                body += data.count
                return
            }
            header.append(data)
            guard let end = header.range(of: Data("\r\n\r\n".utf8)) else {
                if header.count > Self.maxHeader { finish("header too large") }
                return
            }
            headerDone = true
            body = header.count - end.upperBound
            let lines = String(decoding: header[..<end.lowerBound], as: UTF8.self).components(separatedBy: "\r\n")
            header = Data()
            let status = lines.first?.split(separator: " ").dropFirst().first.flatMap { Int($0) } ?? 0
            self.status = status
            for line in lines.dropFirst() {
                let parts = line.split(separator: ":", maxSplits: 1)
                if parts.count == 2, parts[0].lowercased() == "content-length" {
                    expected = Int(parts[1].trimmingCharacters(in: .whitespaces))
                }
            }
            if status != 200 { finish("HTTP \(status)") }
        }

        private func finish(_ error: String?) {
            guard !finished else { return }
            finished = true
            let seconds = Double(DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds) / 1e9
            connection.stateUpdateHandler = nil
            connection.cancel()
            done?(Leg(bytes: body, seconds: seconds, status: status, error: error))
            done = nil
        }
    }
}
