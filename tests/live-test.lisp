(in-package #:dns-backend-doh/tests)

;;; Public DNS over HTTPS servers. Opt in with DNS_LIVE_TESTS=1; CI skips them.

(defun live-p () (equal (uiop:getenv "DNS_LIVE_TESTS") "1"))

(deftest live-doh
  (if (not (live-p))
      (skip "set DNS_LIVE_TESTS=1 for live DNS over HTTPS queries")
      (dolist (server '(("https://cloudflare-dns.com/dns-query" :addresses ("1.1.1.1" "1.0.0.1"))
                        ("https://dns.quad9.net/dns-query" :addresses ("9.9.9.9" "149.112.112.112"))))
        (dolist (method '(:post :get))
          (testing (format nil "~a ~a" (first server) method)
            (let ((r (make-doh-resolver (list server) :method method)))
              (unwind-protect
                   (progn
                     (ok (plusp (length (resolve "example.com" :a :resolver r))))
                     (ok (plusp (length (resolve "gmail.com" :mx :resolver r))))
                     (ok (signals (resolve "nonexistent.invalid" :a :resolver r) 'dns-name-error)))
                (close-doh-resolver r))))))))
