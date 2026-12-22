FROM alpine:3.22
RUN apk add --no-cache tor
COPY torrc /etc/tor/torrc
USER tor
HEALTHCHECK --interval=30s --timeout=5s --start-period=90s CMD nc -z 127.0.0.1 9050
CMD ["tor","-f","/etc/tor/torrc"]
