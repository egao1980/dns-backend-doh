(in-package #:dns-backend-doh)

;;;; DNS over HTTPS (RFC 8484): each query is an application/dns-message,
;;;; POSTed or sent as ?dns=<base64url> with GET, over http-backend-async
;;;; (HTTP/2 when the server offers it, else HTTP/1.1 keep-alive). Failover,
;;;; retries, the search list, padding and the privacy modes are
;;;; dns-protocol's SERVER-RESOLVER.

(defparameter *content-type* "application/dns-message")

;;; --- servers ------------------------------------------------------------------

(defclass doh-server ()
  ((url :initarg :url :reader doh-server-url
        :documentation "https URL or RFC 8484 URI template
(\"https://dns.example/dns-query{?dns}\").")
   (addresses :initarg :addresses :initform '() :reader doh-server-addresses
              :documentation "Bootstrap IP addresses to dial; the URL's host
still goes in SNI, the certificate check and the Host header.")
   (pins :initarg :pins :initform '() :reader doh-server-pins
         :documentation "SPKI SHA-256 pins (base64).")
   (headers :initarg :headers :initform '() :reader doh-server-headers
            :documentation "Extra request headers, an alist (API keys, tokens).")
   (method :initarg :method :initform nil :reader doh-server-method
           :documentation ":POST, :GET, or NIL for the resolver's.")
   (certificate-address :initarg :certificate-address :initform nil
                        :reader doh-server-certificate-address
                        :documentation "An IP address (text) the certificate must
also list as an IP address entry, the URL's host still checked: the plain
resolver's IP of a verified DDR designation (RFC 9462 §4.2). NIL: no such check."))
  (:documentation "One DNS over HTTPS server."))

(defmethod print-object ((s doh-server) stream)
  (print-unreadable-object (s stream :type t)
    (format stream "~a~@[ via ~{~a~^, ~}~]" (doh-server-url s) (doh-server-addresses s))))

(defun make-doh-server (url &key addresses pins headers method token certificate-address)
  "A DOH-SERVER for URL. TOKEN adds Authorization: Bearer TOKEN to HEADERS.
CERTIFICATE-ADDRESS: an IP address the certificate must list too (see
DOH-SERVER-CERTIFICATE-ADDRESS)."
  (check-type url string)
  (unless (string-equal "https://" url :end2 (min 8 (length url)))
    (error 'dns-syntax-error :message (format nil "DoH needs an https URL: ~a" url)))
  (check-type method (member nil :get :post))
  (check-type certificate-address (or null string))
  (make-instance 'doh-server
                 :url url
                 :addresses (if (listp addresses) addresses (list addresses))
                 :pins (if (listp pins) pins (list pins))
                 :headers (append headers
                                  (and token
                                       (list (cons "authorization"
                                                   (http:make-secret
                                                    (format nil "Bearer ~a" token))))))
                 :method method
                 :certificate-address certificate-address))

(defun %server (spec)
  (etypecase spec
    (doh-server spec)
    (string (make-doh-server spec))
    (cons (apply #'make-doh-server spec))))

(defun %host (server) (quri:uri-host (quri:uri (%base-url (doh-server-url server)))))

(defun %base-url (url)
  "URL without its URI template expression."
  (let ((brace (position #\{ url)))
    (if brace (subseq url 0 brace) url)))

(defun doh-query-url (url &optional dns)
  "The request URL for URL (plain or RFC 8484 URI template) and the base64url
DNS (GET), or without DNS (POST). Only the dns variable is expanded, as
{?dns} or {&dns}, the forms RFC 8484 §4.1 uses."
  (let* ((brace (position #\{ url))
         (base (%base-url url))
         (expr (and brace (subseq url brace (1+ (or (position #\} url :start brace)
                                                     (error 'dns-syntax-error
                                                            :message "unclosed { in the URI template")))))))
    (when (and expr (not (member expr '("{?dns}" "{&dns}") :test #'string=)))
      (error 'dns-syntax-error
             :message (format nil "URI template ~a: only {?dns} and {&dns} are known" expr)))
    (cond ((null dns) base)
          (t (format nil "~a~a~a"
                     base
                     (cond ((equal expr "{&dns}") "&dns=")
                           ((equal expr "{?dns}") "?dns=")
                           ((find #\? base) "&dns=")
                           (t "?dns="))
                     dns)))))

;;; --- the resolver ----------------------------------------------------------------

(defclass doh-resolver (server-resolver)
  ((method :initarg :method :initform :post :reader doh-resolver-method)
   (ca-file :initarg :ca-file :initform nil)
   (certificate :initarg :certificate :initform nil)
   (key :initarg :key :initform nil)
   (password :initarg :password :initform nil)
   (http-version :initarg :http-version :initform :auto)
   (context :initform nil :accessor %context)
   (clients :initform '() :accessor %clients
            :documentation "Plist :authenticated / :unauthenticated → HTTP-CLIENT.")
   (lock :initform (bt:make-lock "doh resolver") :reader %lock))
  (:default-initargs :padding 128)
  (:documentation "DNS over HTTPS resolver (RFC 8484)."))

(defun make-doh-resolver (servers &rest keys &key (method :post) ca-file certificate key password
                                                  pins headers token (http-version :auto)
                                                  (padding 128) (privacy :strict) fallback
                                                  (timeout 5) (attempts 2) lifetime rotate
                                                  search (ndots 1) cache)
  "A DOH-RESOLVER over SERVERS: URLs (\"https://dns.example/dns-query\" or a
URI template), lists (url :addresses (\"192.0.2.1\") :pins (…) :headers (…)
:method :get :token \"…\"), or DOH-SERVERs. PINS, HEADERS and TOKEN apply to
servers without their own. METHOD :POST (default) or :GET. CA-FILE: trust
these CAs instead of the OS store. CERTIFICATE / KEY / PASSWORD: a client
certificate. HTTP-VERSION :AUTO (HTTP/2 when offered), :HTTP/1.1 or :HTTP/2.
PADDING: query block size (RFC 8467; NIL: none). PRIVACY :STRICT (default)
or :OPPORTUNISTIC with an optional plain FALLBACK (see SERVER-RESOLVER).
CACHE: NIL (default), T (a fresh DNS-CACHE) or a DNS-CACHE to share."
  (declare (ignore padding privacy fallback timeout attempts lifetime rotate search ndots cache))
  (check-type method (member :get :post))
  (let ((servers (mapcar (lambda (spec)
                           (let ((s (%server spec)))
                             (make-instance 'doh-server
                                            :url (doh-server-url s)
                                            :addresses (doh-server-addresses s)
                                            :pins (or (doh-server-pins s) pins)
                                            :headers (or (doh-server-headers s)
                                                         (doh-server-headers
                                                          (make-doh-server (doh-server-url s)
                                                                           :headers headers
                                                                           :token token)))
                                            :method (doh-server-method s)
                                            :certificate-address (doh-server-certificate-address s))))
                         (if (listp servers) servers (list servers)))))
    (apply #'make-instance 'doh-resolver
           :servers servers :method method :ca-file ca-file :certificate certificate
           :key key :password password :http-version http-version
           (loop for (k v) on keys by #'cddr
                 unless (member k '(:method :ca-file :certificate :key :password :pins
                                    :headers :token :http-version))
                   append (list k v)))))

(defmethod make-designated-resolver ((d doh-designation) &rest keys &key privacy
                                     &allow-other-keys)
  "A DOH-RESOLVER for D (RFC 9462): DESIGNATION-URL, dialled at
DESIGNATION-ADDRESSES (NIL: the URL's host is resolved). :VERIFIED: privacy
:STRICT whatever PRIVACY says, and the certificate must list
DESIGNATION-RESOLVER-ADDRESS. :OPPORTUNISTIC: privacy :OPPORTUNISTIC, same
checks, a DNS-PRIVACY-DOWNGRADE when they fail. Other KEYS go to
MAKE-DOH-RESOLVER."
  (declare (ignore privacy))
  (let ((server (make-doh-server (designation-url d)
                                 :addresses (mapcar #'ip-protocol:ip-string
                                                    (designation-addresses d))
                                 :certificate-address (ip-protocol:ip-string
                                                       (designation-resolver-address d)))))
    (apply #'make-doh-resolver (list server)
           :privacy (ecase (designation-mode d)
                      (:verified :strict)
                      (:opportunistic :opportunistic))
           (loop for (k v) on keys by #'cddr
                 unless (eq k :privacy) append (list k v)))))

(defun close-doh-resolver (resolver)
  "Drop RESOLVER's HTTP clients and free its TLS context."
  (bt:with-lock-held ((%lock resolver))
    (setf (%clients resolver) '())
    (let ((ctx (%context resolver)))
      (when ctx
        (setf (%context resolver) nil)
        (cl+ssl:ssl-ctx-free ctx))))
  resolver)

(defun %make-context (resolver)
  (with-slots (ca-file certificate key password) resolver
    ;; Verify mode none: OpenSSL finishes the handshake on a bad chain and
    ;; http-backend-async checks the result (tls-verify-error) when :verify
    ;; is on, so the opportunistic client can go on unchecked.
    (let ((ctx (cl+ssl:make-context
                :verify-mode cl+ssl:+ssl-verify-none+
                :verify-location (if ca-file (namestring ca-file) :default)
                :certificate-chain-file (and certificate (namestring certificate))
                :private-key-file (and key (namestring key))
                :private-key-password password)))
      (unless ca-file
        (cl-stack-ssl:ssl-ctx-use-system-cert-store ctx))
      (cl-stack-ssl:apply-tls-defaults :context ctx)
      ctx)))

(defun %connect-to (resolver)
  (loop for s in (resolver-servers resolver)
        when (doh-server-addresses s)
          collect (cons (%host s) (doh-server-addresses s))))

(defun %pin-check (resolver)
  "The :TLS-PEER-CHECK: the certificate of a server with a certificate
address must list it, and the key of a server with pins must be one of them."
  (lambda (der host)
    (let ((servers (remove-if-not (lambda (s) (string-equal host (%host s)))
                                  (resolver-servers resolver))))
      (dolist (s servers)
        (let ((ip (doh-server-certificate-address s)))
          (when (and ip
                     (not (handler-case (cl-stack-ssl:certificate-names-host-p der ip)
                            (cl-stack-ssl:ssl-verify-error () nil))))
            (error 'dns-tls-authentication-error
                   :server s :message (format nil "certificate does not list ~A" ip)))))
      (let ((pins (loop for s in servers append (doh-server-pins s))))
        (when pins
          (let ((actual (certificate-der-spki-pin der)))
            (unless (member actual pins :test #'string=)
              (error 'dns-tls-pin-error :server host :pins pins :actual actual))))))))

(defun %client (resolver authenticate)
  "The resolver's HTTP client (one checks the server, one does not)."
  (bt:with-lock-held ((%lock resolver))
    (let ((which (if authenticate :authenticated :unauthenticated)))
      (or (getf (%clients resolver) which)
          (let* ((ctx (or (%context resolver) (setf (%context resolver) (%make-context resolver))))
                 (client (http-protocol:make-http-client
                          (http-backend-async:make-async-backend)
                          :verify authenticate
                          :retry nil
                          :max-redirects 0
                          :http-version (slot-value resolver 'http-version)
                          :defaults (list* :tls-context ctx
                                           :connect-to (%connect-to resolver)
                                           (and authenticate
                                                (list :tls-peer-check (%pin-check resolver)))))))
            (setf (getf (%clients resolver) which) client))))))

(defun %media-type (content-type)
  (and content-type
       (string-trim " " (subseq content-type 0 (or (position #\; content-type)
                                                    (length content-type))))))

(defun %matches-p (query response)
  (and (dns-message-qr response)
       (let ((q (dns-message-questions query)) (r (dns-message-questions response)))
         (and (= (length q) (length r))
              (every (lambda (a b)
                       (and (name-equal (dns-question-name a) (dns-question-name b))
                            (eql (dns-question-type a) (dns-question-type b))))
                     q r)))))

;;; --- HTTP freshness (RFC 8484 §5.1) ---------------------------------------

(defun %directives (value)
  "Cache-Control VALUE → a list of (NAME . ARGUMENT-OR-NIL), names downcased."
  (loop for part in (uiop:split-string (or value "") :separator ",")
        for item = (string-trim '(#\Space #\Tab) part)
        for eq = (position #\= item)
        unless (zerop (length item))
          collect (cons (string-downcase (string-trim '(#\Space #\Tab) (subseq item 0 (or eq (length item)))))
                        (and eq (string-trim '(#\Space #\Tab #\") (subseq item (1+ eq)))))))

(defun %seconds (text)
  (and text (every #'digit-char-p text) (plusp (length text)) (parse-integer text)))

(defun %freshness (response)
  "Seconds RESPONSE stays fresh for an HTTP cache: max-age less Age, 0 for
no-store or no-cache, NIL when the server gives no max-age."
  (let ((directives (%directives (http:response-header response :cache-control))))
    (cond ((or (assoc "no-store" directives :test #'string=)
               (assoc "no-cache" directives :test #'string=))
           0)
          (t
           (let ((max-age (%seconds (cdr (assoc "max-age" directives :test #'string=)))))
             (and max-age
                  (max 0 (- max-age (or (%seconds (http:response-header response :age)) 0)))))))))

(defvar *freshness* nil
  "Inside RESOLVER-QUERY on a DOH-RESOLVER: a box whose cdr is an alist of
(response . freshness seconds) for the answers of that query.")

(defun %http-exchange (resolver server wire timeout authenticate)
  "One HTTP request → the response octets and their HTTP freshness (see
%FRESHNESS). HTTP failures become dns-protocol conditions."
  (let* ((method (or (doh-server-method server) (doh-resolver-method resolver)))
         (headers (append (list (cons "accept" *content-type*))
                          (and (eq method :post) (list (cons "content-type" *content-type*)))
                          (doh-server-headers server)))
         (url (doh-query-url (doh-server-url server)
                             (and (eq method :get)
                                  (stack-encoding:encode wire :encoding :base64url :pad nil))))
         (response
           (handler-case
               (let ((client (%client resolver authenticate)))
                 (http:request method url
                             :client client
                             :headers headers
                             :content (and (eq method :post) wire)
                             :timeout timeout
                             :force-binary t
                             :decompress t))
             (http-backend-async:tls-peer-check-error (e)
               (let ((cause (http-backend-async:tls-peer-check-error-cause e)))
                 (if (typep cause 'dns-error)
                     (error (if (typep cause 'dns-tls-pin-error)
                                (make-condition 'dns-tls-pin-error
                                                :server server :cause e
                                                :pins (dns-tls-pin-error-pins cause)
                                                :actual (dns-tls-pin-error-actual cause))
                                cause))
                     (error 'dns-tls-authentication-error :server server :cause e
                                                          :message "peer check failed"))))
             (http-backend-async:tls-verify-error (e)
               (error 'dns-tls-authentication-error :server server :cause e
                                                    :message (princ-to-string e)))
             (http-protocol:http-tls-error (e)
               (error 'dns-tls-error :server server :cause e
                                     :message (princ-to-string e)))
             (http-protocol:http-timeout-error (e)
               (error 'dns-timeout :seconds timeout :cause e))
             (http-protocol:http-error (e)
               (error 'dns-transport-error :server server :cause e
                                           :message (princ-to-string e)))))
         (status (http:response-status response))
         (content-type (http:response-header response :content-type)))
    (unless (= status 200)
      (error 'dns-http-error :server server :status status :content-type content-type))
    (unless (string-equal (%media-type content-type) *content-type*)
      (error 'dns-http-error :server server :status status :content-type content-type
                             :message "the body is not application/dns-message"))
    (let ((body (http:response-body response)))
      (values (coerce body '(simple-array (unsigned-byte 8) (*)))
              (%freshness response)))))

(defmethod resolver-exchange ((r doh-resolver) server query &key timeout (authenticate t))
  ;; RFC 8484 §4.1: id 0, so the same query caches the same in HTTP
  (let ((q (copy-dns-message query)))
    (setf (dns-message-id q) 0)
    (multiple-value-bind (octets freshness)
        (%http-exchange r server (encode-message q)
                        (or timeout (resolver-timeout r)) authenticate)
      (let ((response (decode-message octets)))
        (unless (%matches-p q response)
          (error 'dns-format-error :message "response does not match the query"))
        (setf (dns-message-id response) (dns-message-id query))
        (when (and *freshness* freshness)
          (push (cons response freshness) (cdr *freshness*)))
        response))))

(defmethod resolver-query :around ((r doh-resolver) message)
  (declare (ignore message))
  (let ((*freshness* (list :freshness)))
    (call-next-method)))

(defmethod resolver-response-lifetime ((r doh-resolver) query response lifetime)
  "RFC 8484 §5.1: keep an answer no longer than its HTTP freshness."
  (declare (ignore query))
  (let ((fresh (cdr (assoc response (cdr *freshness*) :test #'eq)))
        (next (call-next-method)))
    (cond ((null fresh) next)
          ((or (null next) (<= fresh 0)) nil)
          (t (min fresh next)))))

(unless http-backend-async:*event-backend-maker*
  (setf http-backend-async:*event-backend-maker* #'event-backend-libuv:make-libuv-backend))
