(defpackage #:dns-backend-doh
  (:use #:cl #:dns-protocol)
  (:export
   ;; servers
   #:doh-server #:make-doh-server #:doh-server-url #:doh-server-addresses
   #:doh-server-pins #:doh-server-headers #:doh-server-method
   ;; resolver
   #:doh-resolver #:make-doh-resolver #:close-doh-resolver #:doh-query-url
   ;; pins
   #:spki-pin #:certificate-der-spki-pin #:doh-server-certificate-address))

(in-package #:dns-backend-doh)
