# The home server's call relay: the coturn project's own image, a fixed version. Debian's package is years behind on
# security fixes. Raise the version when coturn publishes one.
FROM coturn/coturn:4.19.2-r0-debian
USER root
# A plain copy, without the file's extra network right: the container runs with no rights at all, and Linux then refuses to start the original.
RUN cp /usr/bin/turnserver /usr/local/bin/turnserver
COPY run.sh /run.sh
USER nobody:nogroup
ENTRYPOINT []
CMD ["bash", "/run.sh"]
