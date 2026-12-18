#!/bin/sh
set -eu
flask --app app init-db
exec gunicorn -c gunicorn.conf.py "app:create_app()"
