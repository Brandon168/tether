import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// The build an upload is tagged with: the server keys it by `app: { version, build }` (launches.ts: letters, digits, `.`, `_`, `+`, `-`).
public struct AppBuildInfo: Sendable, Equatable {
  public let version: String
  public let build: String

  public init(version: String, build: String) {
    self.version = version
    self.build = build
  }

  /// The running app's build, from its bundle (CFBundleShortVersionString, CFBundleVersion).
  public static var current: AppBuildInfo {
    let info = Bundle.main.infoDictionary ?? [:]
    return AppBuildInfo(version: info["CFBundleShortVersionString"] as? String ?? "0",
                        build: info["CFBundleVersion"] as? String ?? "0")
  }

  var wire: [String: String] { ["version": version, "build": build] }
}

/// The app's upload outbox (PROTOCOL.md "Field metrics"; the Sev app's FieldMetrics.swift, lifted). Every MetricKit payload and probe
/// diagnostic is saved at once as its upload body `{ kind, id, app, payload }` in `directory`, tagged with this build, and sent with
/// `POST <server>/v1/app/metrics` on the app's token. A file goes once the server takes it (2xx) or refuses its shape (400: the
/// phone drops it); anything else (offline, 401, 404, 5xx) keeps it for the next pass. The newest `keep` files are kept.
/// Only the app's own server ever sees them. The transport is injected, so the outbox is tested without a network.
public actor MetricsOutbox {
  /// Sends one request and returns its HTTP status (0 when there was none).
  public typealias Transport = @Sendable (URLRequest) async throws -> Int

  /// A phone that can't reach the server for weeks keeps the newest this many (about two months of daily payloads).
  public static let keep = 60
  public static let path = "v1/app/metrics"

  private let directory: URL
  private let app: AppBuildInfo
  private let transport: Transport
  private var server: URL?
  private var token: String?
  private var flushing = false

  public init(directory: URL, app: AppBuildInfo = .current, transport: @escaping Transport = MetricsOutbox.urlSessionTransport) {
    self.directory = directory
    self.app = app
    self.transport = transport
  }

  /// The default transport: URLSession, no cache, 30 s.
  public static let urlSessionTransport: Transport = { request in
    let (_, response) = try await URLSession.shared.data(for: request)
    return (response as? HTTPURLResponse)?.statusCode ?? 0
  }

  /// Writes one payload as its upload body. `json` is what MetricKit (or the probe) gave, spliced in as the payload; not an object: dropped.
  public func save(kind: String, json: Data) {
    guard json.first == UInt8(ascii: "{") else { return }
    let id = UUID().uuidString
    guard let head = try? JSONSerialization.data(withJSONObject: ["kind": kind, "id": id, "app": app.wire] as [String: Any], options: [.sortedKeys]),
          head.last == UInt8(ascii: "}") else { return }
    var body = head.dropLast()
    body.append(contentsOf: Array(",\"payload\":".utf8))
    body.append(json)
    body.append(UInt8(ascii: "}"))
    do {
      try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
      // Named by time so the oldest go first and the pruning keeps the newest.
      let name = "\(Int(Date.now.timeIntervalSince1970 * 1000))-\(kind)-\(id).json"
      try Data(body).write(to: directory.appending(path: name), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    } catch {
      // A save that fails loses that one payload and nothing else; the app keeps running.
    }
  }

  /// The server and the token to send with (nil token: nothing goes), then one pass.
  public func connected(server: URL, token: String?) async {
    self.server = server
    self.token = token
    await flush()
  }

  /// One pass over the saved files, oldest first, until one is not taken.
  public func flush() async {
    guard !flushing, let server, let token else { return }
    flushing = true
    defer { flushing = false }
    let fm = FileManager.default
    var files = ((try? fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? [])
      .filter { $0.pathExtension == "json" }.sorted { $0.lastPathComponent < $1.lastPathComponent }
    if files.count > Self.keep {
      for f in files.prefix(files.count - Self.keep) { try? fm.removeItem(at: f) }
      files = Array(files.suffix(Self.keep))
    }
    for f in files {
      guard let body = try? Data(contentsOf: f) else { try? fm.removeItem(at: f); continue }
      var r = URLRequest(url: server.appending(path: Self.path), cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
      r.httpMethod = "POST"
      r.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
      r.setValue("application/json", forHTTPHeaderField: "Content-Type")
      r.httpBody = body
      let status = try? await transport(r)
      guard let status, (200..<300).contains(status) || status == 400 else { return } // the rest wait too: the server isn't there
      try? fm.removeItem(at: f)
    }
  }
}
