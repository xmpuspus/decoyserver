# Rails libraries with the settings that their guides show. ruby client.rb CASE PORT
NAME, PORT = ARGV[0], ARGV[1].to_i
HOST, PASSWORD, AUTHORITY = 'server.test', ENV['PASSWORD'], ENV['AUTHORITY']

def mail(**settings)
  require 'action_mailer'
  login = { user_name: 'app', password: PASSWORD, authentication: :plain }
  limits = { open_timeout: 8, read_timeout: 8 }
  ActionMailer::Base.smtp_settings = { address: HOST, port: PORT, **login, **limits, **settings }
  mailer = Class.new(ActionMailer::Base) do
    def self.name = 'SurveyMailer'
    def hello = mail(from: 'a@server.test', to: 'b@server.test', subject: 'x', body: 'x', content_type: 'text/plain')
  end
  mailer.hello.deliver_now
end

def database(adapter, **settings)
  require 'active_record'
  login = { username: 'app', password: PASSWORD, database: 'db' }
  ActiveRecord::Base.establish_connection({ adapter:, host: HOST, port: PORT, **login, **settings })
  ActiveRecord::Base.connection.execute('select 1')
end

begin
  case NAME
  when 'rails-mail-default' then mail
  when 'rails-mail-starttls' then mail(enable_starttls: true)
  when 'rails-pg-default' then database('postgresql')
  when 'rails-pg-require' then database('postgresql', sslmode: 'require')
  when 'rails-pg-fixed' then database('postgresql', sslmode: 'verify-full', sslrootcert: AUTHORITY)
  when 'rails-trilogy-ssl' then database('trilogy', ssl: true)
  when 'rails-mysql2-required' then database('mysql2', ssl_mode: :required)
  when 'rails-mysql2-fixed' then database('mysql2', ssl_mode: :verify_identity, sslca: AUTHORITY)
  end
rescue StandardError, ScriptError => e
  puts "#{e.class}: #{e.message[0, 250]}"
end
