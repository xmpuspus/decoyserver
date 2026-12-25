# The lab: wrongserver next to the Docker command line. survey/run.py starts one lab for each row.
FROM docker:cli
RUN apk add --no-cache openssl py3-pip
COPY pyproject.toml README.md LICENSE /src/
COPY src /src/src
RUN pip install --quiet --break-system-packages --root-user-action=ignore /src
ENTRYPOINT ["wrongserver"]
