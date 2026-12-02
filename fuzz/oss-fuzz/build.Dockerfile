FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y nasm make python3
RUN git clone --depth 1 https://github.com/BobClawblaw/bitcoinmachinecode.git bmc
WORKDIR bmc
COPY build.sh $SRC/
