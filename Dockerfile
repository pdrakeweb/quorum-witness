FROM python:3.13-alpine
RUN adduser -D -u 10001 witness
COPY witness.py /opt/witness/witness.py
RUN chmod 755 /opt/witness/witness.py
USER witness
ENTRYPOINT ["python3", "/opt/witness/witness.py"]
CMD ["voter", "--config", "/config/voter.json"]
