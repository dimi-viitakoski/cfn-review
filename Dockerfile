FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc AS build
COPY requirements/run.txt /tmp/run.txt
RUN pip install --no-cache-dir --only-binary :all: --require-hashes -r /tmp/run.txt

# Collect only what Python needs to run the tool, with the system libraries that it uses.
FROM build AS parts
RUN set -eu; cd /usr/local/lib/python3.12; \
    rm -rf ensurepip idlelib tkinter turtledemo test pydoc_data lib2to3 config-3.12-* \
      site-packages/pip site-packages/pip-*; \
    find . -path '*/__pycache__/*.pyc' | while read -r file; do \
      to="/parts/compiled$PWD/${file%/__pycache__/*}"; mkdir -p "$to"; mv "$file" "$to"; done; \
    mkdir -p /parts/usr/local/bin /parts/usr/local/lib /parts/work /parts/app; \
    cp -P /usr/local/bin/python3.12 /parts/usr/local/bin/python; \
    cp -a /usr/local/lib/python3.12 /parts/usr/local/lib/; \
    find /usr/local/bin/python3.12 /usr/local/lib/python3.12 -name '*.so' -o -name python3.12 -type f \
      | xargs -n 1 ldd 2>/dev/null | awk '$2 == "=>" && $3 ~ "^/" { print $3 } $1 ~ "^/" { print $1 }' \
      | sort -u | while read -r file; do mkdir -p "/parts$(dirname "$file")"; cp -L "$file" "/parts$file"; done

# Compiled code makes every start faster. It has a folder of its own, because the start scripts put
# their copy of the source over the one in the image. Python compares each file by its checksum, so
# it never uses compiled code that is out of date.
FROM build AS compiled
COPY cfn_review /app/cfn_review
RUN PYTHONDONTWRITEBYTECODE=1 PYTHONPYCACHEPREFIX=/compiled \
    python -m compileall -q --invalidation-mode checked-hash /app/cfn_review

# No shell, no package manager and no other program: nothing in here can start anything else.
FROM scratch AS run
COPY --from=parts /parts /
# Safe path: never import Python files from the folder that holds the templates.
ENV PATH=/usr/local/bin PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONSAFEPATH=1 PYTHONPATH=/app \
    PYTHONPYCACHEPREFIX=/compiled
COPY --from=compiled /compiled/app /compiled/app
COPY cfn_review /app/cfn_review
USER 1000:1000
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/python", "-m", "cfn_review"]

FROM build AS test
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONSAFEPATH=1 PYTHONPATH=/app
COPY requirements/test.txt /tmp/test.txt
RUN pip install --no-cache-dir --only-binary :all: --require-hashes -r /tmp/test.txt
RUN adduser -D -u 1000 reviewer
USER reviewer
WORKDIR /app
ENTRYPOINT ["python", "-m", "pytest"]
# The source is mounted read-only, so code changes need no rebuild.
