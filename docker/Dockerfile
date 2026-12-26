# One image for every role: the authority, both co-signers, the monitor, the publisher, the web server,
# the clients and the tests. Only this build step uses the internet.
FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
COPY requirements.txt /opt/requirements.txt
# A program on some computers inspects HTTPS downloads with its own certificate. The optional secret "extra_ca" makes
# pip trust that certificate for this one step. It is not stored in the image.
RUN --mount=type=secret,id=extra_ca,required=false \
    set -e; \
    if [ -s /run/secrets/extra_ca ]; then \
      cat "$(python -c 'import pip._vendor.certifi as c; print(c.where())')" /run/secrets/extra_ca > /tmp/ca.pem; \
      export PIP_CERT=/tmp/ca.pem; \
    fi; \
    pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore \
      --require-hashes --only-binary=:all: -r /opt/requirements.txt; \
    rm -f /tmp/ca.pem
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/work
WORKDIR /work
