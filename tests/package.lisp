(defpackage #:dns-backend-doh/tests
  (:use #:cl #:rove #:dns-protocol #:dns-backend-doh)
  (:local-nicknames (#:srv #:http-server-protocol)))

(in-package #:dns-backend-doh/tests)

(defun cert (name)
  (namestring (asdf:system-relative-pathname "dns-backend-doh" (format nil "tests/certs/~a" name))))
