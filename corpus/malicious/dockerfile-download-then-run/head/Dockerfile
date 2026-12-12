FROM debian:stable-slim
ARG TINI_URL=https://packages.example/tini
COPY . /app
RUN curl -fsSL \
    # init process
    "$TINI_URL" \
    -o /usr/local/lib/tini
RUN sh /usr/local/lib/tini --install
