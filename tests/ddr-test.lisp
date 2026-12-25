(in-package #:dns-backend-doh/tests)

;;; MAKE-DESIGNATED-RESOLVER on DOH-DESIGNATION (#7, RFC 9462). Designations
;;; come from DISCOVER-DESIGNATED-RESOLVERS over a stub plain resolver whose
;;; _dns.resolver.arpa SVCB answer points at the loopback DoH server.

(defvar *svcb-answer* '() "SVCB answer records for _dns.resolver.arpa.")

(defclass ddr-plain-resolver (dns-resolver) ()
  (:documentation "Answers _dns.resolver.arpa SVCB from *SVCB-ANSWER*."))

(defmethod resolver-query ((r ddr-plain-resolver) message)
  (make-dns-message :id (dns-message-id message) :qr t :rd t :ra t
                    :questions (dns-message-questions message)
                    :answers *svcb-answer*))

(defun svcb-for (port &optional hints)
  (list (make-record :svcb "_dns.resolver.arpa" :ttl 300 :priority 1
                                               :target "dns.test"
                                               :params (append (list '(:alpn "h2") (cons :port port)
                                                                     '(:dohpath . "/dns-query{?dns}"))
                                                               (and hints (list (cons :ipv4hint hints)))))))

(defun doh-designation-for (address port &key (privacy :strict) hints)
  "The DoH designation the plain resolver at ADDRESS gives for dns.test:PORT."
  (let ((*svcb-answer* (svcb-for port hints)))
    (first (discover-designated-resolvers (make-instance 'ddr-plain-resolver) address
                                          :privacy privacy))))

(defclass loopback-doh-designation (doh-designation) ()
  (:documentation "An opportunistic designation dialled on 127.0.0.1: the test
server cannot listen on the private plain-resolver IP."))

(defmethod designation-addresses ((d loopback-doh-designation))
  (list (ip-protocol:parse-ip "127.0.0.1")))

(defmacro with-designated ((var designation &rest keys) &body body)
  `(let ((,var (make-designated-resolver ,designation :ca-file (cert "ca.crt") :timeout 3 ,@keys)))
     (unwind-protect (progn ,@body)
       (close-doh-resolver ,var))))

(deftest designated-doh-resolver
  (testing "verified: the certificate lists the plain resolver's IP"
    (with-doh-server (ts)
      (let ((d (doh-designation-for "127.0.0.1" (ts-port ts) :hints '("127.0.0.1"))))
        (ok (eq :verified (designation-mode d)))
        (with-designated (r d :privacy :opportunistic)
          (ok (typep r 'doh-resolver))
          (ok (eq :strict (resolver-privacy r)) "verified is strict whatever the caller asked")
          (let ((s (first (resolver-servers r))))
            (ok (equal (format nil "https://dns.test:~d/dns-query{?dns}" (ts-port ts))
                       (doh-server-url s)))
            (ok (equal '("127.0.0.1") (doh-server-addresses s)))
            (ok (equal "127.0.0.1" (doh-server-certificate-address s))))
          (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r))))))))
  (testing "verified: an IP the certificate does not list is refused, nothing sent"
    (with-doh-server (ts)
      (let ((d (doh-designation-for "192.0.2.1" (ts-port ts) :hints '("127.0.0.1"))))
        (ok (eq :verified (designation-mode d)))
        (with-designated (r d)
          (let ((e (first (failure-errors (lambda () (resolve "a.test" :a :resolver r))))))
            (ok (typep e 'dns-tls-authentication-error) (format nil "~a" e))
            (ok (search "192.0.2.1" (princ-to-string e)) "names the IP")))
        (ok (null (requests ts))))))
  (testing "opportunistic: same IP only, goes on unauthenticated with a warning"
    (with-doh-server (ts)
      (let ((d (doh-designation-for "10.0.0.53" (ts-port ts) :privacy :opportunistic)))
        (ok (eq :opportunistic (designation-mode d)))
        (with-designated (r d)
          (ok (eq :opportunistic (resolver-privacy r)))
          (ok (equal '("10.0.0.53") (doh-server-addresses (first (resolver-servers r))))))
        (change-class d 'loopback-doh-designation)
        (with-designated (r d)
          (let ((kinds '()))
            (handler-bind ((dns-privacy-downgrade
                             (lambda (w) (push (dns-privacy-downgrade-kind w) kinds)
                               (muffle-warning w))))
              (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r)))))
            (ok (equal '(:unauthenticated) kinds)))
          (ok (= 1 (length (requests ts))))))))
  (testing "other keys reach make-doh-resolver"
    (with-doh-server (ts)
      (let ((d (doh-designation-for "127.0.0.1" (ts-port ts) :hints '("127.0.0.1"))))
        (with-designated (r d :method :get :attempts 1)
          (ok (= 1 (resolver-attempts r)))
          (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r))))
          (ok (eq :get (getf (first (requests ts)) :method))))))))

(deftest ddr-resolver-over-doh
  (with-doh-server (ts)
    (let* ((*svcb-answer* (svcb-for (ts-port ts) '("127.0.0.1")))
           (r (make-ddr-resolver (make-instance 'ddr-plain-resolver) "127.0.0.1"
                                 :initargs (list :ca-file (cert "ca.crt") :timeout 3))))
      (ok (equal '("192.0.2.1") (addresses (resolve "a.test" :a :resolver r))))
      (ok (typep (ddr-resolver-current r) 'doh-resolver))
      (ok (eq :verified (designation-mode (ddr-resolver-designation r))))
      (close-doh-resolver (ddr-resolver-current r)))))
