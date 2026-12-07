(in-package #:dns-backend-doh/tests)

;;; Cross-check with dnspython's DoH client (httpx, h2) against our test
;;; server. Skipped without uv; fails in CI without it.

(defun uv-p ()
  (ignore-errors
   (zerop (nth-value 2 (uiop:run-program '("uv" "--version") :ignore-error-status t)))))

(defun dnspython-doh (port h2 &optional (methods "post,get"))
  (uiop:run-program (list "uv" "run" "-q" "--no-project" "--with" "dnspython" "--with" "dnspython[doh]" "--with" "httpx"
                          "--with" "h2" "python" "-I"
                          (namestring (asdf:system-relative-pathname "dns-backend-doh"
                                                                     "parity/doh_client.py"))
                          (princ-to-string port) (cert "ca.crt") "a.test" "A" (if h2 "2" "1") methods)
                    :output :lines :error-output :output :ignore-error-status t))

(defmacro with-uv (&body body)
  `(cond ((uv-p) ,@body)
         ((equal (uiop:getenv "CI") "true") (fail "uv is missing in CI"))
         (t (skip "uv not on PATH"))))

(deftest dnspython-client-against-our-server
  (with-uv
    (with-doh-server (ts)
      (let ((out (dnspython-doh (ts-port ts) nil)))
        (ok (equal '("NOERROR 192.0.2.1" "NOERROR 192.0.2.1") out) (format nil "~s" out))
        (ok (equal '(:post :get) (mapcar (lambda (q) (getf q :method)) (requests ts))))
        (ok (every (lambda (q) (zerop (mod (getf q :length) 128))) (requests ts))
            "dnspython pads to 128 too")))
    (testing "HTTP/2 (GET: the HTTP/2 test server reads no request body yet, http-server-protocol#41)"
      (with-doh-server (ts :http2 t)
        (let ((out (dnspython-doh (ts-port ts) t "get")))
          (ok (equal '("NOERROR 192.0.2.1") out) (format nil "~s" out))
          (ok (eq :http/2 (getf (first (requests ts)) :protocol))))))))
