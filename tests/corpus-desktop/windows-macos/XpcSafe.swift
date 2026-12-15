import Foundation

final class SafeHelperDelegate: NSObject, NSXPCListenerDelegate {
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection conn: NSXPCConnection) -> Bool {
        let req = "identifier \"com.example.App\" and anchor apple generic and certificate leaf[subject.OU] = \"TEAMID1234\""
        conn.setCodeSigningRequirement(req)
        conn.resume()
        return true
    }
}
