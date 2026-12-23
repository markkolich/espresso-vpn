#!/bin/bash
#
# Measures Espresso builds' throughput and latency in a Linux container, where Netty uses epoll as
# it does on the server:
#
#   perf/run.sh [JAR ...]
#
# The first JAR is the baseline; each after it is compared with it. With none, the runnable JAR a
# full build (mvn clean verify) left in dist/. To see whether a change regressed anything, pass the
# JAR it replaces first and the new one second.
#
# PERF_MAX_REGRESSION=0.25 makes the run fail if a later JAR is more than 25% worse than the first
# on a login or throughput metric (the pings, too noisy, only report). Without it the run only reports.
#
# The report (report.md, report.json, and each JAR's own log) is written to target/perf/. What is
# measured, and how, is described in src/test/java/espresso/perf/ThroughputPerfTest.java.
#
# Load is capped: the container gets 4 CPUs, 4 GiB and no network (the devices, Espresso and the
# download server all talk over its loopback), and the test drives at most four devices with one
# download each, every wait bounded.

set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="maven:3.9-eclipse-temurin-25"
# Inside the repo, so Docker Desktop can share it; target/ is never committed.
WORK="${REPO}/target/perf-work"
OUT="${REPO}/target/perf"

if [ $# -eq 0 ]; then
    set -- "${REPO}"/dist/*-runnable.jar
fi

rm -rf "${WORK}" "${OUT}"
mkdir -p "${WORK}/jars" "${OUT}"

# A fresh copy of the sources, built clean in the container: Linux classes, never the Mac's.
rsync -a --exclude target --exclude node_modules --exclude node --exclude dist --exclude .git \
    "${REPO}/" "${WORK}/src/"

JARS=""
i=0
for jar in "$@"; do
    if [ ! -f "${jar}" ]; then
        echo "No JAR ${jar}" >&2
        exit 1
    fi

    i=$((i + 1))
    name="${i}-$(basename "${jar}")"
    cp "${jar}" "${WORK}/jars/${name}"
    JARS="${JARS:+${JARS},}/jars/${name}"
done

STATUS=0
docker run --rm --network none --cpus 4 --memory 4g --pids-limit 1024 \
    -v "${WORK}/src:/src" -v "${WORK}/jars:/jars:ro" -v "${HOME}/.m2:/root/.m2" -w /src "${IMAGE}" \
    mvn -o -q -Pperf -Dskip.installnodenpm -Dskip.npm clean test \
    -Despresso.perf.jars="${JARS}" \
    ${PERF_MAX_REGRESSION:+-Despresso.perf.max-regression=${PERF_MAX_REGRESSION}} || STATUS=$?

if [ -d "${WORK}/src/target/perf" ]; then
    cp -R "${WORK}/src/target/perf/." "${OUT}/"
fi

if [ -f "${OUT}/report.md" ]; then
    echo
    cat "${OUT}/report.md"
    echo
    echo "Report and logs: ${OUT}"
fi

exit "${STATUS}"
