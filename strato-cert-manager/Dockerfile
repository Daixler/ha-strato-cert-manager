ARG BUILD_FROM
FROM ${BUILD_FROM}

ENV LANG=C.UTF-8 \
    PYTHONUNBUFFERED=1 \
    PIP_BREAK_SYSTEM_PACKAGES=1

# System packages:
#   - python3 / py3-pip       -> runtime + dependency install
#   - certbot                 -> ACME client
#   - openssh-client          -> ssh / scp for certificate distribution
#   - sshpass                 -> optional password-based SSH (key auth is preferred)
#   - openssl, ca-certificates, tzdata
RUN apk add --no-cache \
        python3 \
        py3-pip \
        py3-cryptography \
        certbot \
        openssh-client \
        sshpass \
        openssl \
        ca-certificates \
        tzdata

# Python dependencies
COPY requirements.txt /tmp/requirements.txt
RUN pip3 install --no-cache-dir -r /tmp/requirements.txt

# Application
COPY rootfs /
# run.sh lives in the add-on root (outside rootfs/), so copy it explicitly.
COPY run.sh /run.sh
RUN chmod +x /run.sh /app/auth_hook.py /app/cleanup_hook.py

WORKDIR /app
CMD [ "/run.sh" ]
