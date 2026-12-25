FROM ruby:3.4
RUN gem install --no-document actionmailer activerecord pg trilogy mysql2
COPY client.rb /app/client.rb
ENTRYPOINT ["ruby", "/app/client.rb"]
