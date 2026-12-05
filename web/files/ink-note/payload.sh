#!/bin/bash
echo "Content-Type: application/octet-stream"
echo "Content-Disposition: attachment; filename=\"blog.bin\""
echo "Content-Length: $(stat -c%s "/var/www/ink-note-private/cgi-bin/blog")"
echo ""
cat "/var/www/ink-note-private/cgi-bin/blog"
