# Official CICFlowMeter (github.com/ahlashkari/CICFlowMeter), built from source at a pinned commit, OFFLINE use only:
#   docker run --rm --network none -v <pcap dir>:/in:ro -v <csv dir>:/out sentinel-cicflowmeter:98a5eba
# Nothing is installed on the Windows host. The container never captures; it only reads pcap files.
FROM eclipse-temurin:8-jdk-jammy@sha256:1875de38138b685e8fb03963db7a4bb1427c397c6eeb46f87e9e68ef427fa1b7

ARG CFM_COMMIT=98a5ebad0df579cc8b43eedd3421b3ae87699901
RUN apt-get update \
 && apt-get install -y --no-install-recommends git libpcap0.8 ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN git clone https://github.com/ahlashkari/CICFlowMeter.git . \
 && git checkout --detach "${CFM_COMMIT}" \
 && git rev-parse HEAD > /CFM_COMMIT

# jNetPcap is not on Maven Central: install the jar shipped in the repo into the local Maven repo (what the README's
# `mvn install:install-file` does), without installing Maven itself.
RUN set -e; d=/root/.m2/repository/org/jnetpcap/jnetpcap/1.4.1; mkdir -p "$d"; \
    cp jnetpcap/linux/jnetpcap-1.4.r1425/jnetpcap.jar "$d/jnetpcap-1.4.1.jar"; \
    printf '<?xml version="1.0"?><project><modelVersion>4.0.0</modelVersion><groupId>org.jnetpcap</groupId><artifactId>jnetpcap</artifactId><version>1.4.1</version><packaging>jar</packaging></project>' > "$d/jnetpcap-1.4.1.pom"

# Build with the project's own Gradle wrapper (Gradle 4.2 on JDK 8), then install the CLI distribution.
RUN chmod +x gradlew && ./gradlew --no-daemon -q installDist -x test \
 && mkdir -p /opt/cfm && cp -r build/install/CICFlowMeter/* /opt/cfm/ \
 && ls /opt/cfm/bin /opt/cfm/lib | head -50

# jNetPcap 1.4's libjnetpcap.so links against the unversioned name "libpcap.so"; Ubuntu ships libpcap.so.0.8 only.
RUN ln -s "$(readlink -f /usr/lib/x86_64-linux-gnu/libpcap.so.0.8)" /usr/lib/x86_64-linux-gnu/libpcap.so && ldconfig \
 && ldd /opt/cfm/lib/native/libjnetpcap.so | grep pcap

ENV LD_LIBRARY_PATH=/opt/cfm/lib/native
WORKDIR /opt/cfm
# Cmd <input pcap file or dir> <output dir>
ENTRYPOINT ["java", "-Djava.library.path=/opt/cfm/lib/native", "-cp", "/opt/cfm/lib/*", "cic.cs.unb.ca.ifm.Cmd"]
CMD ["/in", "/out"]
