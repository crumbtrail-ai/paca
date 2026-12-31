# The outside services this installation talks to, answered locally: the company's sign-in, webhooks, the agent service.
FROM python:3.13-alpine
WORKDIR /srv
COPY outside.py .
EXPOSE 80
CMD ["python", "-u", "/srv/outside.py"]
