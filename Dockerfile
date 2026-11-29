FROM alpine
RUN apk add --no-cache ca-certificates openssh-client-default

ARG TARGETPLATFORM
COPY $TARGETPLATFORM/sshw /app/sshw
COPY $TARGETPLATFORM/sshw-transformer /usr/local/bin/sshw-transformer
WORKDIR /app
ENTRYPOINT ["/app/sshw"]
