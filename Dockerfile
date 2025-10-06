FROM rust:1.90

WORKDIR /usr/src/zerocopy_proxy
COPY . .

RUN cargo install --path .

CMD ["zerocopy_proxy"]

