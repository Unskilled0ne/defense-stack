# effigy range: a disposable Linux host where techniques are detonated under an
# strace sensor and scored against the detection rule pack. Nothing here phones
# home; every technique acts only on this throwaway container.
FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends strace python3 passwd cron \
 && rm -rf /var/lib/apt/lists/*

COPY techniques/  /effigy/techniques/
COPY detections/  /effigy/detections/
COPY harness/     /effigy/harness/
COPY samples/     /effigy/samples/
COPY tests/       /effigy/tests/
WORKDIR /effigy
RUN chmod +x techniques/*.sh harness/*.sh samples/*.sh tests/*.sh
CMD ["bash", "tests/run_emulation.sh"]
