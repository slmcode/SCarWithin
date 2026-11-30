import Foundation
import Darwin

final class HaojueConnection {
    private let log: (String) -> Void
    private let queue = DispatchQueue(label: "CarWithin.haoJue", qos: .userInitiated)
    
    private var isRunning = false
    private var serverSockets: [Int32] = []
    
    private let lock = NSLock()
    private var latestFrame: Data?
    private let targetAddress: String

    init(local: String, target: String, log: @escaping (String) -> Void) {
        self.targetAddress = target
        self.log = log
    }

    // 返回仪表要求的分辨率
    func start() throws -> (Int, Int) {
        isRunning = true
        probePermission()
        
        // 开启 10922 (控制) 和 10921 (媒体) 监听
        startListener(port: 10922, isControl: true)
        startListener(port: 10921, isControl: false)
        
        log("豪爵：TCP 服务端已启动")
        return (800, 384)
    }

    func checkHealth() throws {
        if !isRunning { throw NSError(domain: "Haojue", code: -1) }
    }

    func waitWritable() throws {
        // 仪表主动拉帧，无需等待
    }

    // 接收 CarWithin 编码好的 H.264 数据
    func send(_ data: Data) {
        lock.lock()
        latestFrame = data
        lock.unlock()
    }

    func close() {
        isRunning = false
        lock.lock()
        for s in serverSockets { Darwin.close(s) }
        serverSockets.removeAll()
        lock.unlock()
    }

    // MARK: - 内部网络与协议处理
    private func probePermission() {
        queue.async { [weak self] in
            guard let self = self, self.isRunning else { return }
            let payload = "{\"phoneType\":\"Android\",\"packageName\":\"com.steelmate.hjcnmoto\"}".data(using: .utf8)!
            let packet = self.f16(cmd: 0x70000010, payload: payload)
            
            let socket = self.createSocket(ip: self.targetAddress, port: 10930)
            if socket >= 0 {
                _ = self.sendAll(socket: socket, data: packet)
                var buffer = [UInt8](repeating: 0, count: 1024)
                let n = recv(socket, &buffer, buffer.count, 0)
                if n > 0 {
                    self.log("豪爵仪表同意投屏")
                }
                Darwin.close(socket)
            } else {
                self.log("探测失败，请检查 Wi-Fi")
            }
        }
    }

    private func startListener(port: UInt16, isControl: Bool) {
        queue.async { [weak self] in
            guard let self = self, self.isRunning else { return }
            let server = socket(AF_INET, SOCK_STREAM, 0)
            guard server >= 0 else { return }
            
            var reuse: Int32 = 1
            setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
            
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            addr.sin_addr.s_addr = INADDR_ANY
            
            let bindRes = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(server, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            
            guard bindRes >= 0, listen(server, 5) >= 0 else {
                Darwin.close(server)
                return
            }
            
            self.lock.lock()
            self.serverSockets.append(server)
            self.lock.unlock()
            
            while self.isRunning {
                var clientAddr = sockaddr()
                var clientAddrLen = socklen_t(MemoryLayout<sockaddr>.size)
                let client = accept(server, &clientAddr, &clientAddrLen)
                
                if client >= 0 {
                    DispatchQueue.global(qos: .userInitiated).async {
                        if isControl { self.handleControl(socket: client) }
                        else { self.handleMedia(socket: client) }
                    }
                } else {
                    break
                }
            }
            Darwin.close(server)
        }
    }

    private func handleControl(socket: Int32) {
        while isRunning {
            guard let (cmd, _) = readF16(socket: socket) else { break }
            switch cmd {
            case 0x10010:
                let info = "{\"pxcVersion\":\"1.0.2\",\"phoneUUID\":\"BRIDGE\",\"phoneBrand\":\"Apple\",\"phoneModel\":\"iPhone\",\"phoneOsVersion\":\"27.0.1\",\"phoneOs\":\"iOS\",\"package\":\"com.steelmate.hjcnmoto\",\"versionCode\":229,\"token\":0,\"pubkey\":\"eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4=\",\"encryptedHUID\":\"eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXg==\",\"bluetoothName\":\"CarWithin\",\"supportH264IFrame\":true,\"supportFunction\":0}"
                _ = sendAll(socket: socket, data: f16(cmd: 0x10011, payload: info.data(using: .utf8)!))
            case 0x103E0:
                _ = sendAll(socket: socket, data: f16(cmd: 0x103E1))
                let conn = "{\"isOk\":true,\"errCode\":0,\"errMsg\":\"\",\"id\":\"\",\"client_set\":\"easy_conn\"}"
                _ = sendAll(socket: socket, data: f16(cmd: 0x201C0, payload: conn.data(using: .utf8)!))
            case 0x10630:
                _ = sendAll(socket: socket, data: f16(cmd: 0x10631, payload: "{\"city\":\"\",\"temp\":\"25\",\"desc\":\"\"}".data(using: .utf8)!))
            case 0x107A0:
                _ = sendAll(socket: socket, data: f16(cmd: 0x107A1, payload: "{\"info\":[]}".data(using: .utf8)!))
            default:
                _ = sendAll(socket: socket, data: f16(cmd: cmd + 1))
            }
        }
        Darwin.close(socket)
    }

    private func handleMedia(socket: Int32) {
        while isRunning {
            guard let (cmd, _, _) = readF8(socket: socket) else { break }
            switch cmd {
            case 64:
                _ = sendAll(socket: socket, data: f8(cmd: 65))
            case 114: // 仪表拉流
                lock.lock()
                let frame = latestFrame
                lock.unlock()
                
                if let frame = frame {
                    var pkt = Data()
                    var len = UInt32(frame.count).littleEndian
                    pkt.append(withUnsafeBytes(of: &len) { Data($0) })
                    pkt.append(frame)
                    _ = sendAll(socket: socket, data: pkt)
                } else {
                    _ = sendAll(socket: socket, data: f8(cmd: 115))
                }
            case 16:
                var pkt = f8(cmd: 17)
                var mode: UInt32 = 2; var w: UInt16 = 800; var h: UInt16 = 384
                pkt.append(withUnsafeBytes(of: &mode.littleEndian) { Data($0) })
                pkt.append(withUnsafeBytes(of: &w.littleEndian) { Data($0) })
                pkt.append(withUnsafeBytes(of: &h.littleEndian) { Data($0) })
                pkt.append(0)
                _ = sendAll(socket: socket, data: pkt)
            case 112:
                _ = sendAll(socket: socket, data: f8(cmd: 113))
            default:
                _ = sendAll(socket: socket, data: f8(cmd: cmd + 1))
            }
        }
        Darwin.close(socket)
    }

    // MARK: - 协议拼包
    private func f16(cmd: UInt32, payload: Data = Data()) -> Data {
        var data = Data()
        var c = cmd.littleEndian
        var n = UInt32(16 + payload.count).littleEndian
        var chk = (n ^ c).littleEndian
        data.append(withUnsafeBytes(of: &c) { Data($0) })
        data.append(withUnsafeBytes(of: &n) { Data($0) })
        data.append(withUnsafeBytes(of: &chk) { Data($0) })
        data.append(Data(repeating: 0, count: 4))
        data.append(payload)
        return data
    }

    private func f8(cmd: UInt16, payload: Data = Data()) -> Data {
        var data = Data()
        var c = cmd.littleEndian
        var n = UInt16(payload.count).littleEndian
        data.append(withUnsafeBytes(of: &c) { Data($0) })
        data.append(withUnsafeBytes(of: &n) { Data($0) })
        data.append(Data(repeating: 0, count: 4))
        data.append(payload)
        return data
    }

    private func readF16(socket: Int32) -> (UInt32, Data)? {
        var header = [UInt8](repeating: 0, count: 16)
        guard recv(socket, &header, 16, MSG_WAITALL) == 16 else { return nil }
        let cmd = UInt32(header[0]) | (UInt32(header[1]) << 8) | (UInt32(header[2]) << 16) | (UInt32(header[3]) << 24)
        let n = UInt32(header[4]) | (UInt32(header[5]) << 8) | (UInt32(header[6]) << 16) | (UInt32(header[7]) << 24)
        var payload = Data()
        if n > 16 {
            var buf = [UInt8](repeating: 0, count: Int(n - 16))
            _ = recv(socket, &buf, buf.count, MSG_WAITALL)
            payload = Data(buf)
        }
        return (cmd, payload)
    }

    private func readF8(socket: Int32) -> (UInt16, UInt16, Data)? {
        var header = [UInt8](repeating: 0, count: 8)
        guard recv(socket, &header, 8, MSG_WAITALL) == 8 else { return nil }
        let cmd = UInt16(header[0]) | (UInt16(header[1]) << 8)
        let n = UInt16(header[2]) | (UInt16(header[3]) << 8)
        var payload = Data()
        if n > 0 {
            var buf = [UInt8](repeating: 0, count: Int(n))
            _ = recv(socket, &buf, buf.count, MSG_WAITALL)
            payload = Data(buf)
        }
        return (cmd, n, payload)
    }

    private func createSocket(ip: String, port: UInt16) -> Int32 {
        let sock = socket(AF_INET, SOCK_STREAM, 0)
        guard sock >= 0 else { return -1 }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr(ip)
        let result = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return result >= 0 ? sock : -1
    }

    private func sendAll(socket: Int32, data: Data) -> Bool {
        return data.withUnsafeBytes { ptr in
            var sent = 0
            while sent < data.count {
                let n = send(socket, ptr.baseAddress!.advanced(by: sent), data.count - sent, 0)
                if n <= 0 { return false }
                sent += n
            }
            return true
        }
    }
}
