FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    curl \
    wget \
    sudo \
    git \
    opensbi \
    ca-certificates \
    && apt-get clean

# 安装 Rust 工具链（nightly）
RUN curl https://sh.rustup.rs -sSf | bash -s -- -y && \
    . "$HOME/.cargo/env" && \
    rustup install nightly-2024-08-01 && \
    rustup default nightly-2024-08-01

ENV PATH="/root/.cargo/bin:$PATH"

# 下载并解压 LoongArch 交叉编译器
RUN wget https://github.com/LoongsonLab/oscomp-toolchains-for-oskernel/releases/download/gcc-13.2.0-loongarch64/gcc-13.2.0-loongarch64-linux-gnu.tgz && \
    mkdir -p /opt && \
    tar -C /opt -xzf gcc-13.2.0-loongarch64-linux-gnu.tgz && \
    rm gcc-13.2.0-loongarch64-linux-gnu.tgz

ENV PATH="/opt/gcc-13.2.0-loongarch64-linux-gnu/bin:$PATH"

# 下载并解压 riscv64-musl 交叉编译器
RUN wget https://musl.cc/riscv64-linux-musl-cross.tgz && \
    tar -xvzf riscv64-linux-musl-cross.tgz && \
    rm riscv64-linux-musl-cross.tgz

ENV PATH="/riscv64-linux-musl-cross/bin:$PATH"

WORKDIR /mnt/MONKEY_ByteOS

CMD ["/bin/bash"]
