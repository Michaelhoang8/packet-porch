FROM python@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e
RUN apk add --no-cache tcpdump=4.99.6-r1 tshark=4.6.9-r0
WORKDIR /project
ENTRYPOINT ["python", "capture/local_capture.py"]
