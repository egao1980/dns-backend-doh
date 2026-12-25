(in-package #:dns-backend-doh/tests)

;;; A loopback DoH server: an http-server-protocol router on Hunchentoot (or
;;; the HTTP/2 backend) with TLS from the test CA, answering from a small
;;; zone. Options: a bearer token it requires (401 without), a client CA
;;; (mutual TLS), HTTP/2.

(defparameter *zone*
  (list (list "a.test" :a (list (make-record :a "a.test" :ttl 60 :address "192.0.2.1")))
        (list "a.test" :aaaa (list (make-record :aaaa "a.test" :ttl 60 :address "2001:db8::1")))
        (list "host.corp.test" :a (list (make-record :a "host.corp.test" :address "10.0.0.7")))))

(defun zone-answer (query)
  (let* ((q (first (dns-message-questions query)))
         (entry (find-if (lambda (e) (and (name-equal (first e) (dns-question-name q))
                                          (eq (second e) (dns-question-type q))))
                         *zone*))
         (known (find (dns-question-name q) *zone* :key #'first :test #'name-equal)))
    (pad-message
     (make-dns-message :id (dns-message-id query) :qr t :rd t :ra t
                       :rcode (if known :noerror :nxdomain)
                       :questions (dns-message-questions query)
                       :answers (third entry)
                       :edns (make-dns-edns))
     :block 468)))

(defstruct (doh-test-server (:conc-name ts-))
  server port log (lock (bt:make-lock "doh test server"))
  (requests '())                        ; plists, newest first
  token
  (cache-control "max-age=60")          ; the Cache-Control answers carry
  age)                                  ; the Age header, or NIL

(defun ts-note (ts plist)
  (bt:with-lock-held ((ts-lock ts)) (push plist (ts-requests ts))))

(defun %header (env name)
  (let ((h (getf env :headers)))
    (and (hash-table-p h)
         (or (gethash name h) (gethash (string-downcase name) h)))))

(defun %read-body (env)
  (let ((in (getf env :raw-body))
        (n (getf env :content-length)))
    (if n
        (let ((buf (make-array n :element-type '(unsigned-byte 8))))
          (read-sequence buf in)
          buf)
        (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)))
          (loop for b = (read-byte in nil) while b do (vector-push-extend b out))
          (coerce out '(simple-array (unsigned-byte 8) (*)))))))

(defun %dns-app (ts)
  (lambda (env)
    (let* ((method (getf env :request-method))
           (auth (%header env "authorization"))
           (wire (if (eq method :post)
                     (%read-body env)
                     (let ((dns (cdr (assoc "dns" (srv:query-params env) :test #'string=))))
                       (and dns (coerce (stack-encoding:decode dns :encoding :base64url)
                                        '(simple-array (unsigned-byte 8) (*))))))))
      (ts-note ts (list :method method :length (length wire) :auth auth
                        :port (getf env :remote-port) :protocol (getf env :server-protocol)
                        :content-type (or (getf env :content-type) (%header env "content-type"))))
      (cond ((and (ts-token ts) (not (equal auth (format nil "Bearer ~a" (ts-token ts)))))
             '(401 (:content-type "text/plain") ("token required")))
            ((null wire) '(400 (:content-type "text/plain") ("no dns")))
            (t
             (let ((query (decode-message wire)))
               (list 200 (list* :content-type "application/dns-message"
                                :cache-control (ts-cache-control ts)
                                (and (ts-age ts) (list :age (princ-to-string (ts-age ts)))))
                     (encode-message (zone-answer query)))))))))

(defun %free-port ()
  (let ((s (usocket:socket-listen "127.0.0.1" 0 :reuse-address t)))
    (prog1 (usocket:get-local-port s) (usocket:socket-close s))))

(defun start-doh-server (&key token client-ca http2 (cert "server.crt") (key "server.key")
                           (cache-control "max-age=60") age)
  (let* ((ts (make-doh-test-server :token token :log (make-string-output-stream)
                                   :cache-control cache-control :age age))
         (router (srv:make-router))
         (port (%free-port)))
    (srv:add-route router "/dns-query" (%dns-app ts) :method '(:get :post))
    (srv:add-route router "/not-dns"
                   (lambda (env)
                     (declare (ignore env))
                     '(200 (:content-type "text/html") ("<html></html>")))
                   :method '(:get :post))
    (setf (ts-port ts) port
          (ts-server ts)
          (srv:serve (srv:router-app router)
                     :port port :ssl-cert (cert cert) :ssl-key (cert key) :log (ts-log ts)
                     :backend (if http2
                                  (http-server-backend-http2:make-http2-server-backend)
                                  (http-server-backend-hunchentoot:make-hunchentoot-backend
                                   :ssl-client-ca (and client-ca (cert client-ca))))))
    (sleep 0.2)
    ts))

(defun stop-doh-server (ts) (srv:stop (ts-server ts)))

(defmacro with-doh-server ((var &rest options) &body body)
  `(let ((,var (start-doh-server ,@options)))
     (unwind-protect (progn ,@body)
       (stop-doh-server ,var))))

(defun local-url (ts &optional (path "/dns-query"))
  (format nil "https://dns.test:~d~a" (ts-port ts) path))

(defun local-server (ts &rest keys &key (path "/dns-query") &allow-other-keys)
  "A server spec for TS: https://dns.test:PORT/… dialled at 127.0.0.1."
  (list* (local-url ts path) :addresses '("127.0.0.1")
         (loop for (k v) on keys by #'cddr unless (eq k :path) append (list k v))))
