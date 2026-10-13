FROM python:3
RUN pip install requests \
    flask==2.0
RUN curl -o x http://example.com/tool
