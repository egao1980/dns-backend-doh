(in-package #:dns-backend-doh/tests)

(defparameter +server-pin+ "8+K/rm50l22vlC0uui46wR47+zPvK9pKcrbTB/akhdU="
  "SPKI pin of tests/certs/server.crt, from the openssl CLI (tests/certs/README.md).")

(defmacro with-resolver ((var servers &rest keys) &body body)
  `(let ((,var (make-doh-resolver ,servers :ca-file (cert "ca.crt") :timeout 3 ,@keys)))
     (unwind-protect (progn ,@body)
       (close-doh-resolver ,var))))

(defun addresses (records)
  (mapcar (lambda (r) (ip-protocol:ip-string (record-address r))) records))

(defun failure-errors (thunk)
  "The DNS-NO-NAMESERVERS errors THUNK ends with, or its other condition."
  (handler-case (progn (funcall thunk) nil)
    (dns-no-nameservers (c) (mapcar #'cdr (dns-no-nameservers-errors c)))
    (dns-error (c) (list c))))

(defun requests (ts) (reverse (ts-requests ts)))

(deftest query-urls
  (ok (string= "https://d.test/dns-query" (doh-query-url "https://d.test/dns-query{?dns}")))
  (ok (string= "https://d.test/dns-query?dns=AAAB"
               (doh-query-url "https://d.test/dns-query{?dns}" "AAAB")))
  (ok (string= "https://d.test/q?x=1&dns=AAAB" (doh-query-url "https://d.test/q?x=1{&dns}" "AAAB")))
  (ok (string= "https://d.test/q?dns=AAAB" (doh-query-url "https://d.test/q" "AAAB")))
  (ok (signals (doh-query-url "https://d.test/q{?name}" "x") 'dns-syntax-error))
  (ok (signals (make-doh-server "http://d.test/q") 'dns-syntax-error)))

(deftest post-and-get
  (with-doh-server (ts)
    (with-resolver (r (list (local-server ts)))
      (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r))))
      (ok (equal '("2001:db8::1") (addresses (resolve "a.test" :aaaa :resolver r))))
      (ok (signals (resolve "missing.test" :a :resolver r) 'dns-name-error)))
    (with-resolver (r (list (local-server ts)) :method :get)
      (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r)))))
    (with-resolver (r (list (local-server ts :path "/dns-query{?dns}" :method :get)))
      (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r)))))
    (let ((reqs (requests ts)))
      (ok (equal '(:post :post :post :get :get) (mapcar (lambda (q) (getf q :method)) reqs)))
      (ok (equal "application/dns-message" (getf (first reqs) :content-type)))
      (testing "queries padded to 128-octet blocks (RFC 8467)"
        (ok (every (lambda (q) (zerop (mod (getf q :length) 128))) reqs)))
      (testing "one connection for the POST resolver (keep-alive)"
        (ok (= 1 (length (remove-duplicates (mapcar (lambda (q) (getf q :port))
                                                    (subseq reqs 0 3))))))))))

(deftest id-is-zero-on-the-wire
  (with-doh-server (ts)
    (with-resolver (r (list (local-server ts)))
      (let ((response (resolver-query r (make-query "a.test" :a :id 4242))))
        (ok (= 4242 (dns-message-id response)) "the caller's id comes back")))))

(deftest token-header
  (with-doh-server (ts :token "s3cret")
    (with-resolver (r (list (local-server ts)) :token "s3cret")
      (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r)))))
    (with-resolver (r (list (local-server ts :headers '(("authorization" . "Bearer s3cret"))))
                    :token "wrong")
      (ok (resolve "a.test" :a :resolver r) "the server's own headers win"))
    (with-resolver (r (list (local-server ts)) :attempts 1)
      (let ((e (first (failure-errors (lambda () (resolve "a.test" :a :resolver r))))))
        (ok (typep e 'dns-http-error) (format nil "~a" e))
        (ok (and (typep e 'dns-http-error) (eql 401 (dns-http-error-status e))))))
    (ok (equal '("Bearer s3cret" "Bearer s3cret" nil)
               (mapcar (lambda (q) (getf q :auth)) (requests ts))))))

(deftest wrong-content-type
  (with-doh-server (ts)
    (with-resolver (r (list (local-server ts :path "/not-dns")) :attempts 1)
      (let ((e (first (failure-errors (lambda () (resolve "a.test" :a :resolver r))))))
        (ok (typep e 'dns-http-error) (format nil "~a" e))
        (ok (and (typep e 'dns-http-error) (search "text/html" (dns-http-error-content-type e))))))
    (with-resolver (r (list (local-server ts :path "/nowhere")) :attempts 1)
      (let ((e (first (failure-errors (lambda () (resolve "a.test" :a :resolver r))))))
        (ok (and (typep e 'dns-http-error) (eql 404 (dns-http-error-status e))) (format nil "~a" e))))))

(deftest certificate-checks
  (testing "wrong name refused, nothing sent"
    (with-doh-server (ts)
      (with-resolver (r (list (list (format nil "https://wrong.test:~d/dns-query" (ts-port ts))
                                    :addresses '("127.0.0.1")))
                      :attempts 1)
        (let ((e (first (failure-errors (lambda () (resolve "a.test" :a :resolver r))))))
          (ok (typep e 'dns-tls-authentication-error) (format nil "~a" e))))
      (ok (null (requests ts)))))
  (testing "untrusted CA refused"
    (with-doh-server (ts :cert "rogue.crt" :key "rogue.key")
      (with-resolver (r (list (local-server ts)) :attempts 1)
        (ok (typep (first (failure-errors (lambda () (resolve "a.test" :a :resolver r))))
                   'dns-tls-authentication-error)))
      (ok (null (requests ts)))))
  (testing "pins"
    (with-doh-server (ts)
      (with-resolver (r (list (local-server ts :pins (list +server-pin+))))
        (ok (resolve "a.test" :a :resolver r)))
      (with-resolver (r (list (local-server ts)) :attempts 1
                      :pins '("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="))
        (let ((e (first (failure-errors (lambda () (resolve "a.test" :a :resolver r))))))
          (ok (typep e 'dns-tls-pin-error) (format nil "~a" e))
          (ok (and (typep e 'dns-tls-pin-error)
                   (string= +server-pin+ (dns-tls-pin-error-actual e))))))
      (ok (= 1 (length (requests ts))) "only the right pin sent a query"))))

(deftest mutual-tls
  (with-doh-server (ts :client-ca "ca.crt")
    (with-resolver (r (list (local-server ts))
                    :certificate (cert "client.crt") :key (cert "client.key"))
      (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r)))))
    (with-resolver (r (list (local-server ts)) :attempts 1)
      (ok (failure-errors (lambda () (resolve "a.test" :a :resolver r)))
          "no client certificate: refused"))
    (ok (= 1 (length (requests ts))))))

(deftest http2-reuse
  (with-doh-server (ts :http2 t)
    ;; GET: the HTTP/2 test server reads no request body yet, http-server-protocol#41
    (with-resolver (r (list (local-server ts)) :http-version :http/2 :method :get)
      (dotimes (i 3)
        (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r)))))
      (let ((reqs (requests ts)))
        (ok (= 3 (length reqs)))
        (ok (every (lambda (q) (eq :http/2 (getf q :protocol))) reqs)
            (format nil "~s" (mapcar (lambda (q) (getf q :protocol)) reqs)))
        (let ((log (get-output-stream-string (ts-log ts))))
          (ok (= 1 (count-matches " Connected" log)) (format nil "one connection: ~a" log)))))))

(defun count-matches (needle text)
  (loop for start = 0 then (+ p (length needle))
        for p = (search needle text :start2 start)
        while p count t))

(deftest failover
  (let ((dead-port (%free-port)))
    (with-doh-server (ts)
      (with-resolver (r (list (list (format nil "https://dns.test:~d/dns-query" dead-port)
                                    :addresses '("127.0.0.1"))
                              (local-server ts)))
        (let ((seen '()))
          (handler-bind ((dns-exchange-failed
                           (lambda (c) (push (dns-exchange-failed-error c) seen))))
            (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r)))))
          (ok (typep (first seen) 'dns-error) (format nil "~a" seen)))))))

(deftest answer-cache
  (testing "#5: :cache reaches dns-protocol's answer cache"
    (with-doh-server (ts)
      (with-resolver (r (list (local-server ts)) :cache t)
        (ok (typep (resolver-cache r) 'dns-cache))
        (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r))))
        (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r))))
        (ok (= 1 (dns-cache-hits (resolver-cache r))))
        (ok (= 1 (dns-cache-misses (resolver-cache r)))))))
  (testing "no cache by default"
    (with-doh-server (ts)
      (with-resolver (r (list (local-server ts)))
        (ok (null (resolver-cache r)))))))

(defun cached-ttls (&rest server-options)
  "TTLs of a.test's A answer from the server, then from the cache; hits; size."
  (let ((ts (apply #'start-doh-server server-options)))
    (unwind-protect
         (with-resolver (r (list (local-server ts)) :cache t)
           (list (mapcar #'record-ttl (resolve "a.test" :a :resolver r))
                 (mapcar #'record-ttl (resolve "a.test" :a :resolver r))
                 (dns-cache-hits (resolver-cache r))
                 (dns-cache-size (resolver-cache r))))
      (stop-doh-server ts))))

(deftest-parametrize http-max-age
    ((options expected)
     :ids ("below-ttl" "quoted" "age" "above-ttl" "none" "zero" "no-store" "no-cache")
     ('(:cache-control "max-age=5") '((60) (5) 1 1))
     ('(:cache-control "public, max-age=\"20\"") '((60) (20) 1 1))
     ('(:cache-control "max-age=30" :age 25) '((60) (5) 1 1))
     ('(:cache-control "max-age=300") '((60) (60) 1 1))
     ('(:cache-control nil) '((60) (60) 1 1))
     ('(:cache-control "max-age=0") '((60) (60) 0 0))
     ('(:cache-control "no-store") '((60) (60) 0 0))
     ('(:cache-control "no-cache, max-age=60") '((60) (60) 0 0)))
  (testing "#5: the cache keeps an answer no longer than its HTTP freshness"
    (ok (equal expected (apply #'cached-ttls options)))))

(defclass plain-resolver (dns-resolver)
  ((asked :initform 0 :accessor plain-asked)))

(defmethod resolver-query ((r plain-resolver) message)
  (incf (plain-asked r))
  (zone-answer message))

(deftest privacy-modes
  (testing "strict: a bad certificate is an error, never a downgrade"
    (with-doh-server (ts :cert "rogue.crt" :key "rogue.key")
      (with-resolver (r (list (local-server ts)))
        (ok (signals (resolve "a.test" :a :resolver r) 'dns-no-nameservers)))
      (ok (null (requests ts))))
    (ok (signals (make-doh-resolver "https://dns.test/dns-query"
                                    :fallback (make-instance 'plain-resolver))
                 'dns-error)
        "strict mode takes no plain fallback"))
  (testing "opportunistic: encrypted without authentication, with a warning"
    (with-doh-server (ts :cert "rogue.crt" :key "rogue.key")
      (with-resolver (r (list (local-server ts)) :privacy :opportunistic)
        (let ((kinds '()))
          (handler-bind ((dns-privacy-downgrade
                           (lambda (w) (push (dns-privacy-downgrade-kind w) kinds) (muffle-warning w))))
            (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r)))))
          (ok (equal '(:unauthenticated) kinds))))))
  (testing "opportunistic: plain fallback once every server failed"
    (let ((plain (make-instance 'plain-resolver)))
      (with-resolver (r (list (list (format nil "https://dns.test:~d/dns-query" (%free-port))
                                    :addresses '("127.0.0.1")))
                      :privacy :opportunistic :fallback plain :attempts 1)
        (let ((kinds '()))
          (handler-bind ((dns-privacy-downgrade
                           (lambda (w) (push (dns-privacy-downgrade-kind w) kinds) (muffle-warning w))))
            (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r)))))
          (ok (equal '(:cleartext) kinds))
          (ok (= 1 (plain-asked plain))))))))

(deftest search-list
  (with-doh-server (ts)
    (with-resolver (r (list (local-server ts)) :search '("corp.test"))
      (ok (equal '("10.0.0.7") (addresses (resolve "host" :a :resolver r)))))))
