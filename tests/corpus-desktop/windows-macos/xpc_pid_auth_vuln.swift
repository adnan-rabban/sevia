import Foundation

final class InsecureHelperDelegate: NSObject, NSXPCListenerDelegate {
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection conn: NSXPCConnection) -> Bool {
        let clientPid = conn.processIdentifier
        return clientPid > 0
    }
}
