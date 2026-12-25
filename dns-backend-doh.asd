(defsystem "dns-backend-doh"
  :version "0.3.0"
  :description "DNS over HTTPS (RFC 8484) for dns-protocol: POST and GET application/dns-message over http-backend-async on libuv, HTTP/2, auth headers, mutual TLS, own CA, SPKI pins, bootstrap addresses, EDNS padding, designated resolvers (DDR, RFC 9462)"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ((:version "dns-protocol" "0.11.0")
               (:version "http-protocol" "0.5.5")
               (:version "http-backend-async" "0.5.0")
               "event-backend-libuv"
               "http2"
               (:version "cl-stack-ssl" "3.5.9.23") "quri" "bordeaux-threads"
               "ip-protocol"
               (:version "crypto-protocol" "0.5.1") "crypto-backend-ironclad"
               "encoding-protocol")
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "pins")
               (:file "resolver"))
  :in-order-to ((test-op (test-op "dns-backend-doh/tests"))))

(defsystem "dns-backend-doh/tests"
  :depends-on ("dns-backend-doh" (:version "rove" "0.15.1") (:version "rove-fixtures" "0.1.2") "bordeaux-threads"
               "http-server-protocol" (:version "http-server-backend-hunchentoot" "0.5.0")
               "http-server-backend-http2" "usocket")
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "server")
               (:static-file "../parity/doh_client.py")
               (:file "doh-test")
               (:file "ddr-test")
               (:file "parity-test")
               (:file "live-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
