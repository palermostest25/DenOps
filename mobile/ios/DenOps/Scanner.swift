import SwiftUI
import VisionKit

struct Scanner: UIViewControllerRepresentable {
    let found: (Link) -> Void

    static var works: Bool { DataScannerViewController.isSupported }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let c = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])], isHighlightingEnabled: true)
        c.delegate = context.coordinator
        try? c.startScanning()
        return c
    }

    func updateUIViewController(_ c: DataScannerViewController, context: Context) {}

    func makeCoordinator() -> Watcher { Watcher(found) }

    final class Watcher: NSObject, DataScannerViewControllerDelegate {
        let found: (Link) -> Void
        private var done = false

        init(_ found: @escaping (Link) -> Void) { self.found = found }

        func dataScanner(_ s: DataScannerViewController, didAdd items: [RecognizedItem], allItems: [RecognizedItem]) {
            for case let .barcode(code) in items {
                guard !done, let link = code.payloadStringValue.flatMap(Link.init) else { continue }
                done = true
                s.stopScanning()
                found(link)
            }
        }
    }
}
