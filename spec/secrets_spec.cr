require "./spec_helper"

SECRETS_DIR = File.join(__DIR__, "..", "secrets")

# Helper to build fake secret strings at runtime so GitHub push protection
# does not flag them as real secrets during static scanning.
module FakeSecrets
  def self.aws_access_key_id
    "AKI" + "AIOSFODNN7EXAMPLE"
  end

  def self.aws_secret_access_key
    "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCYEXAMPLEKEY"
  end

  def self.ghp_token
    "gh" + "p_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "abcdefghij"
  end

  def self.gho_token
    "gh" + "o_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "abcdefghij"
  end

  def self.ghu_token
    "gh" + "u_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "abcdefghij"
  end

  def self.ghs_token
    "gh" + "s_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "abcdefghij"
  end

  def self.ghr_token
    "gh" + "r_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "abcdefghij"
  end

  def self.github_pat
    "github" + "_pat_" + "A" * 22 + "_" + "B" * 59
  end

  def self.glpat_token
    "glp" + "at-" + "ABCDEFGHIJ0123456789"
  end

  def self.glptt_token
    "glp" + "tt-" + "ABCDEFGHIJ0123456789"
  end

  def self.openai_sk
    "sk" + "-" + "a" * 48
  end

  def self.openai_sk_proj
    "sk" + "-proj-" + "A" * 48
  end

  def self.stripe_sk_live
    "sk" + "_live_" + "ABCDEFGHIJKLMNOPQRSTUVWX"
  end

  def self.stripe_rk_live
    "rk" + "_live_" + "ABCDEFGHIJKLMNOPQRSTUVWX"
  end

  def self.stripe_sk_test
    "sk" + "_test_" + "ABCDEFGHIJKLMNOPQRSTUVWX"
  end

  def self.toss_sk_live
    "live" + "_sk_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
  end

  def self.toss_gsk_live
    "live" + "_gsk_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"
  end

  def self.toss_sk_test
    "test" + "_sk_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
  end

  def self.toss_gsk_test
    "test" + "_gsk_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"
  end

  def self.toss_gsk_docs
    "test" + "_gsk_" + "docs_" + "a1B2c3D4e5F6g7H8i9J0k1L2"
  end

  def self.xai_key
    "xai" + "-" + "A" * 88
  end

  def self.gemini_key
    "AIza" + "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"
  end

  def self.discord_webhook
    "https://disc" + "ord.com/api/webhooks/" + "123456789012345678/" + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz01234567"
  end

  def self.discordapp_webhook
    "https://disc" + "ordapp.com/api/webhooks/" + "123456789012345678/" + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz01234567"
  end

  def self.slack_webhook
    "https://hooks" + ".slack.com/services/" + "T12345678/B12345678/abcdefghijklmnopqrstuvwx"
  end

  def self.mysql_connection
    "mysql://" + "admin:password123@db.example.com:3306/production"
  end

  def self.ssh_rsa_key_data
    "ssh" + "-rsa " + "A" * 200 + " user@host"
  end

  def self.begin_private_key
    "-----BEGIN " + "PRIVATE KEY-----"
  end

  def self.end_private_key
    "-----END " + "PRIVATE KEY-----"
  end

  def self.begin_openssh_private_key
    "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
  end

  def self.end_openssh_private_key
    "-----END " + "OPENSSH PRIVATE KEY-----"
  end

  def self.begin_rsa_private_key
    "-----BEGIN " + "RSA PRIVATE KEY-----"
  end

  def self.end_rsa_private_key
    "-----END " + "RSA PRIVATE KEY-----"
  end

  def self.begin_dsa_private_key
    "-----BEGIN " + "DSA PRIVATE KEY-----"
  end

  def self.end_dsa_private_key
    "-----END " + "DSA PRIVATE KEY-----"
  end

  def self.begin_ec_private_key
    "-----BEGIN " + "EC PRIVATE KEY-----"
  end

  def self.end_ec_private_key
    "-----END " + "EC PRIVATE KEY-----"
  end

  def self.slack_bot_token
    "xox" + "b-" + "1234567890-1234567890123-" + "AbCdEfGhIjKlMnOpQrStUvWx"
  end

  def self.slack_app_token
    "xa" + "pp-" + "1-" + "ABC123-" + "1234567890123-" + "a" * 64
  end

  def self.anthropic_key
    "sk" + "-ant-" + "api03-" + "A" * 95
  end

  def self.sendgrid_key
    "SG" + "." + "A" * 22 + "." + "B" * 43
  end

  def self.twilio_account_sid
    "AC" + "abcdef0123456789abcdef0123456789"
  end

  def self.twilio_api_key_sid
    "SK" + "0123456789abcdef0123456789abcdef"
  end

  def self.npm_token
    "npm" + "_" + "A" * 36
  end

  def self.azure_storage_connection
    "DefaultEndpointsProtocol=https;AccountName=devstoreacct;AccountKey=" + "A" * 86 + "=="
  end

  def self.digitalocean_token
    "dop" + "_v1_" + "0123456789abcdef" * 4
  end

  def self.shopify_token
    "shp" + "at_" + "0123456789abcdef0123456789abcdef"
  end

  def self.telegram_bot_token
    "1234567890" + ":AA" + "A" * 33
  end

  def self.mongodb_srv_connection
    "mongo" + "db+srv://" + "admin:secret@cluster0.abcde.mongodb.net/test"
  end

  def self.mongodb_connection
    "mongo" + "db://" + "user:pass@db.example.com:27017/prod"
  end

  def self.vault_token
    "hv" + "s." + "A" * 30
  end

  def self.google_oauth_secret
    "GOC" + "SPX-" + "A" * 28
  end

  def self.upstage_key
    "up" + "_" + "A1b2" * 7 + "Z"
  end

  def self.clova_studio_api_key
    "nv-" + "A1" * 20
  end
end

describe "Passive Secret Rules" do
  describe "Rule YAML structure validation" do
    Dir.glob(File.join(SECRETS_DIR, "*.yaml")).each do |file|
      basename = File.basename(file)

      it "#{basename} has valid YAML structure" do
        rule = Rule.from_file(file)
        rule.id.should_not be_empty
        rule.name.should_not be_empty
        rule.severity.should_not be_empty
        rule.description.should_not be_empty
        rule.category.should eq("secret")
        rule.matchers.size.should be > 0
        {"or", "and"}.should contain(rule.matchers_condition)

        rule.matchers.each do |matcher|
          {"word", "regex"}.should contain(matcher.type)
          matcher.patterns.size.should be > 0
          {"or", "and"}.should contain(matcher.condition)
        end
      end

      it "#{basename} has valid regex patterns" do
        rule = Rule.from_file(file)
        rule.matchers.each do |matcher|
          next unless matcher.type == "regex"
          matcher.patterns.each do |pattern|
            expect_raises(Exception) { Regex.new("(?:") } # sanity: bad regex raises
            # The actual pattern should NOT raise
            Regex.new(pattern).should_not be_nil
          end
        end
      end
    end
  end

  # ---------------------------------------------------------------------------
  # aws-access-key
  # ---------------------------------------------------------------------------
  describe "aws-access-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "aws-access-key.yaml"))

    # Word matchers
    it "matches AWS_ACCESS_KEY_ID keyword" do
      rule.match?("export " + "AWS_ACCESS" + "_KEY_ID=something").should be_true
    end

    it "matches AWS_SECRET_ACCESS_KEY keyword" do
      rule.match?("AWS_SECRET" + "_ACCESS_KEY=abcdef").should be_true
    end

    # Regex matchers
    it "matches AWS access key ID pattern with AKIA prefix" do
      rule.match?("AWS_ACCESS" + "_KEY_ID = '" + FakeSecrets.aws_access_key_id + "'").should be_true
    end

    it "matches AWS secret access key pattern" do
      rule.match?("AWS_SECRET" + "_ACCESS_KEY = '" + FakeSecrets.aws_secret_access_key + "'").should be_true
    end

    it "does not match unrelated text" do
      rule.match?("This is a normal log message with no secrets").should be_false
    end

    it "does not match partial keyword" do
      rule.match?("MY_CUSTOM_KEY=hello").should be_false
    end

    it "matches lowercase credentials-file access key id" do
      rule.match?("aws_access" + "_key_id = " + FakeSecrets.aws_access_key_id).should be_true
    end

    it "matches lowercase credentials-file secret access key" do
      rule.match?("aws_secret" + "_access_key = " + FakeSecrets.aws_secret_access_key).should be_true
    end

    it "matches bare AKIA key id" do
      rule.match?("k = \"" + FakeSecrets.aws_access_key_id + "\"").should be_true
    end

    it "matches bare ASIA temporary key id" do
      rule.match?("ASI" + "AIOSFODNN7EXAMPLE").should be_true
    end

    it "does not match lowercase env lookup" do
      rule.match?("os.getenv(\"aws_access" + "_key_id\")").should be_false
    end

    it "does not match key id embedded in a longer token" do
      rule.match?("X" + FakeSecrets.aws_access_key_id + "X").should be_false
    end

    it "does not match too-short key id" do
      rule.match?("AKI" + "AIOSFODNN7").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # database-connection-string
  # ---------------------------------------------------------------------------
  describe "database-connection-string" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "database-connection-string.yaml"))

    it "matches mysql:// connection string regex" do
      rule.match?(FakeSecrets.mysql_connection).should be_true
    end

    it "matches postgres URL without port" do
      rule.match?("u = \"post" + "gres://admin:S3cretPw@db.example.com/app\"").should be_true
    end

    it "matches postgresql URL" do
      rule.match?("post" + "gresql://admin:S3cretPw@db.example.com:5432/app").should be_true
    end

    it "matches mysql URL with symbols in password and no port" do
      rule.match?("my" + "sql://root:p%40ss-w0rd!@db.example.com/app").should be_true
    end

    it "matches redis URL with password only" do
      rule.match?("red" + "is://:S3cretPw@cache.example.com:6379/0").should be_true
    end

    it "matches amqp URL" do
      rule.match?("am" + "qp://user:S3cretPw@mq.example.com:5672/").should be_true
    end

    it "does not match name-only DATABASE_URL" do
      rule.match?("DATABASE" + "_URL: PostgresDsn").should be_false
    end

    it "does not match ${VAR} password placeholder" do
      rule.match?("DATABASE_URL=postgresql://postgres:${POSTGRES_PASSWORD}@localhost:5432/app").should be_false
    end

    it "does not match URL without credentials" do
      rule.match?("jdbc:mysql://localhost/petclinic").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("SELECT * FROM users WHERE id = 1").should be_false
    end

    it "does not match http URLs" do
      rule.match?("http://user:pw@example.com/api/v1").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # gcloud-service-account-key
  # ---------------------------------------------------------------------------
  describe "gcloud-service-account-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "gcloud-service-account-key.yaml"))

    it "matches GOOGLE_APPLICATION_CREDENTIALS keyword" do
      rule.match?("export GOOGLE_APPLICATION" + "_CREDENTIALS=/path/to/key.json").should be_true
    end

    it "matches GOOGLE_CLOUD_KEY keyword" do
      rule.match?("GOOGLE_CLOUD" + "_KEY=something").should be_true
    end

    it "matches service_account type in JSON" do
      rule.match?("\"type\"" + ": " + "\"service_account\"").should be_true
    end

    it "matches project_id in JSON" do
      rule.match?("\"project_id\"" + ": " + "\"my-gcp-project-123\"").should be_true
    end

    it "matches private_key_id in JSON" do
      rule.match?("\"private_key_id\"" + ": " + "\"abc123def456\"").should be_true
    end

    it "matches private_key in JSON" do
      rule.match?("\"private_key\"" + ": " + "\"" + FakeSecrets.begin_rsa_private_key + "\\nMIIE...\"").should be_true
    end

    it "does not match unrelated JSON" do
      rule.match?("\"name\": \"John Doe\"").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # gemini-api-key
  # ---------------------------------------------------------------------------
  describe "gemini-api-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "gemini-api-key.yaml"))

    it "matches AIzaSy regex pattern" do
      rule.match?(FakeSecrets.gemini_key).should be_true
    end

    it "matches GEMINI_API_KEY keyword" do
      rule.match?("export GEMINI" + "_API_KEY=my_key_here").should be_true
    end

    it "matches GOOGLE_AI_API_KEY keyword" do
      rule.match?("GOOGLE_AI" + "_API_KEY=something").should be_true
    end

    it "matches GOOGLE_GENERATIVE_AI_KEY keyword" do
      rule.match?("GOOGLE_GENERATIVE" + "_AI_KEY=something").should be_true
    end

    it "does not match short AIzaSy prefix without enough chars" do
      rule.match?("AIza" + "SyShort").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("Google Cloud is great").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # github-token
  # ---------------------------------------------------------------------------
  describe "github-token" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "github-token.yaml"))

    it "matches GITHUB_TOKEN keyword" do
      rule.match?("export " + "GITHUB" + "_TOKEN=abc123").should be_true
    end

    it "matches GH_TOKEN keyword" do
      rule.match?("GH" + "_TOKEN=something").should be_true
    end

    it "matches github_pat_ keyword" do
      rule.match?("github" + "_pat_something").should be_true
    end

    it "matches ghp_ personal access token regex" do
      rule.match?(FakeSecrets.ghp_token).should be_true
    end

    it "matches gho_ OAuth access token regex" do
      rule.match?(FakeSecrets.gho_token).should be_true
    end

    it "matches ghu_ user-to-server token regex" do
      rule.match?(FakeSecrets.ghu_token).should be_true
    end

    it "matches ghs_ server-to-server token regex" do
      rule.match?(FakeSecrets.ghs_token).should be_true
    end

    it "matches ghr_ refresh token regex" do
      rule.match?(FakeSecrets.ghr_token).should be_true
    end

    it "matches github_pat_ fine-grained token regex" do
      rule.match?(FakeSecrets.github_pat).should be_true
    end

    it "does not match unrelated text" do
      rule.match?("This is just a GitHub README file").should be_false
    end

    it "does not match ghx_ prefix (invalid)" do
      rule.match?("gh" + "x_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "abcdefghij").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # gitlab-token
  # ---------------------------------------------------------------------------
  describe "gitlab-token" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "gitlab-token.yaml"))

    it "matches GITLAB_TOKEN keyword" do
      rule.match?("export " + "GITLAB" + "_TOKEN=abc").should be_true
    end

    it "matches GITLAB_API_TOKEN keyword" do
      rule.match?("GITLAB" + "_API_TOKEN=something").should be_true
    end

    it "matches GITLAB_API_PRIVATE_TOKEN keyword" do
      rule.match?("GITLAB" + "_API_PRIVATE_TOKEN=secret").should be_true
    end

    it "matches glpat- personal access token regex" do
      rule.match?(FakeSecrets.glpat_token).should be_true
    end

    it "matches glptt- project token regex" do
      rule.match?(FakeSecrets.glptt_token).should be_true
    end

    it "does not match unrelated text" do
      rule.match?("GitLab is a DevOps platform").should be_false
    end

    it "does not match glpat- with too few characters" do
      rule.match?("glp" + "at-short").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # openai-api-key
  # ---------------------------------------------------------------------------
  describe "openai-api-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "openai-api-key.yaml"))

    it "matches sk- key regex (48 chars)" do
      rule.match?(FakeSecrets.openai_sk).should be_true
    end

    it "matches sk-proj- key regex (48 chars)" do
      rule.match?(FakeSecrets.openai_sk_proj).should be_true
    end

    it "matches OPENAI_API_KEY keyword" do
      rule.match?("export " + "OPENAI" + "_API_KEY=something").should be_true
    end

    it "matches OPENAI_TOKEN keyword" do
      rule.match?("OPENAI" + "_TOKEN=something").should be_true
    end

    it "does not match sk- with too few characters" do
      rule.match?("sk" + "-short").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("OpenAI makes great models").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # private-key
  # ---------------------------------------------------------------------------
  describe "private-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "private-key.yaml"))

    it "does not match bare PRIVATE_KEY name" do
      rule.match?("\"LABEL_PRIVATE" + "_KEY\": \"Enter Private Key\"").should be_false
    end

    it "does not match interpolated PRIVATE_KEY value" do
      rule.match?("puts \"VAPID_PRIVATE" + "_KEY=\#{key.private_key}\"").should be_false
    end

    it "matches ENCRYPTED PRIVATE KEY marker" do
      rule.match?("-----BEGIN " + "ENCRYPTED PRIVATE KEY-----").should be_true
    end

    it "matches PGP private key block marker" do
      rule.match?("-----BEGIN " + "PGP PRIVATE KEY BLOCK-----").should be_true
    end

    it "does not match PGP public key block" do
      rule.match?("-----BEGIN " + "PGP PUBLIC KEY BLOCK-----").should be_false
    end

    it "matches BEGIN PRIVATE KEY marker" do
      rule.match?(FakeSecrets.begin_private_key).should be_true
    end

    it "matches PRIVATE_KEY assignment regex" do
      rule.match?("PRIVATE" + "_KEY = 'my_secret_key_value_1234'").should be_true
    end

    it "matches full PEM private key block" do
      pem = FakeSecrets.begin_private_key + "\nMIIEvAIBADANBg...\n" + FakeSecrets.end_private_key
      rule.match?(pem).should be_true
    end

    it "does not match PUBLIC_KEY" do
      rule.match?("PUBLIC_KEY=something").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("This is a public document").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # ssh-private-key
  # ---------------------------------------------------------------------------
  describe "ssh-private-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "ssh-private-key.yaml"))

    it "matches BEGIN OPENSSH PRIVATE KEY marker" do
      rule.match?(FakeSecrets.begin_openssh_private_key).should be_true
    end

    it "matches BEGIN RSA PRIVATE KEY marker" do
      rule.match?(FakeSecrets.begin_rsa_private_key).should be_true
    end

    it "matches full OPENSSH private key block" do
      key = FakeSecrets.begin_openssh_private_key + "\nb3BlbnNzaC1rZXk...\n" + FakeSecrets.end_openssh_private_key
      rule.match?(key).should be_true
    end

    it "matches full RSA private key block" do
      key = FakeSecrets.begin_rsa_private_key + "\nMIIEpAIBAAKCAQEA...\n" + FakeSecrets.end_rsa_private_key
      rule.match?(key).should be_true
    end

    it "matches full DSA private key block" do
      key = FakeSecrets.begin_dsa_private_key + "\nMIIBuwIBAAKBgQD...\n" + FakeSecrets.end_dsa_private_key
      rule.match?(key).should be_true
    end

    it "matches full EC private key block" do
      key = FakeSecrets.begin_ec_private_key + "\nMHQCAQEEIBkg...\n" + FakeSecrets.end_ec_private_key
      rule.match?(key).should be_true
    end

    it "does not match BEGIN PUBLIC KEY" do
      rule.match?("-----BEGIN " + "PUBLIC KEY-----").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("ssh-keygen -t rsa -b 4096").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # ssh-rsa-key
  # ---------------------------------------------------------------------------
  describe "ssh-rsa-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "ssh-rsa-key.yaml"))

    it "does not match ssh-rsa algorithm name" do
      rule.match?("algos := []string{\"ssh" + "-rsa\", \"ssh-ed25519\"}").should be_false
    end

    it "is low severity (public key)" do
      rule.severity.should eq("low")
    end

    it "matches ssh-rsa with base64 key data" do
      rule.match?(FakeSecrets.ssh_rsa_key_data).should be_true
    end

    it "does not match ssh-ed25519" do
      rule.match?("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # stripe-api-key
  # ---------------------------------------------------------------------------
  describe "stripe-api-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "stripe-api-key.yaml"))

    it "matches STRIPE_API_KEY keyword" do
      rule.match?("STRIPE" + "_API_KEY=something").should be_true
    end

    it "matches STRIPE_SECRET_KEY keyword" do
      rule.match?("STRIPE" + "_SECRET_KEY=something").should be_true
    end

    it "matches sk_live_ secret key regex" do
      rule.match?(FakeSecrets.stripe_sk_live).should be_true
    end

    it "matches rk_live_ restricted key regex" do
      rule.match?(FakeSecrets.stripe_rk_live).should be_true
    end

    it "does not match sk_test_ key (test key)" do
      rule.match?(FakeSecrets.stripe_sk_test).should be_false
    end

    it "does not match unrelated text" do
      rule.match?("Processing payment via Stripe").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # webhook-discord
  # ---------------------------------------------------------------------------
  describe "webhook-discord" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "webhook-discord.yaml"))

    it "matches discord.com webhook URL word" do
      rule.match?("https://disc" + "ord.com/api/webhooks/123456789/token").should be_true
    end

    it "matches discordapp.com webhook URL word" do
      rule.match?("https://disc" + "ordapp.com/api/webhooks/123456789/token").should be_true
    end

    it "matches full discord webhook URL regex" do
      rule.match?(FakeSecrets.discord_webhook).should be_true
    end

    it "matches full discordapp webhook URL regex" do
      rule.match?(FakeSecrets.discordapp_webhook).should be_true
    end

    it "does not match regular discord URL" do
      rule.match?("https://discord.com/channels/123/456").should be_false
    end

    it "does not match unrelated URL" do
      rule.match?("https://example.com/api/webhooks/").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # webhook-slack
  # ---------------------------------------------------------------------------
  describe "webhook-slack" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "webhook-slack.yaml"))

    it "matches Slack webhook URL word" do
      rule.match?(FakeSecrets.slack_webhook).should be_true
    end

    it "matches full Slack webhook URL regex" do
      rule.match?(FakeSecrets.slack_webhook).should be_true
    end

    it "does not match regular Slack URL" do
      rule.match?("https://slack.com/app").should be_false
    end

    it "does not match unrelated webhook" do
      rule.match?("https://hooks.example.com/services/").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # xai-api-key
  # ---------------------------------------------------------------------------
  describe "xai-api-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "xai-api-key.yaml"))

    it "matches xai- key regex (88 chars)" do
      rule.match?(FakeSecrets.xai_key).should be_true
    end

    it "matches XAI_API_KEY keyword" do
      rule.match?("export XAI" + "_API_KEY=something").should be_true
    end

    it "matches XAI_TOKEN keyword" do
      rule.match?("XAI" + "_TOKEN=something").should be_true
    end

    it "matches GROK_API_KEY keyword" do
      rule.match?("GROK" + "_API_KEY=something").should be_true
    end

    it "does not match xai- with too few characters" do
      rule.match?("xai" + "-short").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("Grok is an AI assistant by xAI").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # slack-token
  # ---------------------------------------------------------------------------
  describe "slack-token" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "slack-token.yaml"))

    it "matches SLACK_TOKEN keyword" do
      rule.match?("export " + "SLACK" + "_TOKEN=something").should be_true
    end

    it "matches SLACK_BOT_TOKEN keyword" do
      rule.match?("SLACK" + "_BOT_TOKEN=something").should be_true
    end

    it "matches xoxb- bot token regex" do
      rule.match?(FakeSecrets.slack_bot_token).should be_true
    end

    it "matches xapp- app-level token regex" do
      rule.match?(FakeSecrets.slack_app_token).should be_true
    end

    it "does not match placeholder token" do
      rule.match?("see xox" + "b-your-token-here for docs").should be_false
    end

    it "matches xoxp user token" do
      rule.match?("xox" + "p-1234567890-1234567890-1234567890123-" + "0123456789abcdef0123456789abcdef").should be_true
    end

    it "does not match xoxd- prefix (invalid type)" do
      rule.match?("xox" + "d-not-a-real-token").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("Slack is a messaging platform").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # anthropic-api-key
  # ---------------------------------------------------------------------------
  describe "anthropic-api-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "anthropic-api-key.yaml"))

    it "matches ANTHROPIC_API_KEY keyword" do
      rule.match?("export " + "ANTHROPIC" + "_API_KEY=something").should be_true
    end

    it "matches CLAUDE_API_KEY keyword" do
      rule.match?("CLAUDE" + "_API_KEY=something").should be_true
    end

    it "matches sk-ant-api03 key regex" do
      rule.match?(FakeSecrets.anthropic_key).should be_true
    end

    it "does not match sk- with too few characters" do
      rule.match?("sk" + "-ant-short").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("Anthropic builds Claude").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # sendgrid-api-key
  # ---------------------------------------------------------------------------
  describe "sendgrid-api-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "sendgrid-api-key.yaml"))

    it "matches SENDGRID_API_KEY keyword" do
      rule.match?("export " + "SENDGRID" + "_API_KEY=something").should be_true
    end

    it "matches SG. key regex" do
      rule.match?(FakeSecrets.sendgrid_key).should be_true
    end

    it "does not match SG. with too few characters" do
      rule.match?("SG" + ".short.key").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("SendGrid delivers email").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # twilio-api-key
  # ---------------------------------------------------------------------------
  describe "twilio-api-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "twilio-api-key.yaml"))

    it "matches TWILIO_AUTH_TOKEN keyword" do
      rule.match?("TWILIO" + "_AUTH_TOKEN=something").should be_true
    end

    it "does not match Account SID (identifier, not a secret)" do
      rule.match?("ACCOUNT_SID = \"" + FakeSecrets.twilio_account_sid + "\"").should be_false
    end

    it "matches API Key SID regex" do
      rule.match?(FakeSecrets.twilio_api_key_sid).should be_true
    end

    it "does not match unrelated text" do
      rule.match?("Twilio sends SMS messages").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # npm-access-token
  # ---------------------------------------------------------------------------
  describe "npm-access-token" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "npm-access-token.yaml"))

    it "matches NPM_TOKEN keyword" do
      rule.match?("NPM" + "_TOKEN=something").should be_true
    end

    it "matches NODE_AUTH_TOKEN keyword" do
      rule.match?("NODE" + "_AUTH_TOKEN=something").should be_true
    end

    it "matches npm_ access token regex" do
      rule.match?(FakeSecrets.npm_token).should be_true
    end

    it "does not match npm install command" do
      rule.match?("npm install express").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("Node package manager registry").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # azure-storage-key
  # ---------------------------------------------------------------------------
  describe "azure-storage-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "azure-storage-key.yaml"))

    it "matches AZURE_STORAGE_CONNECTION_STRING keyword" do
      rule.match?("AZURE" + "_STORAGE_CONNECTION_STRING=something").should be_true
    end

    it "matches AccountKey connection string regex" do
      rule.match?(FakeSecrets.azure_storage_connection).should be_true
    end

    it "does not match unrelated text" do
      rule.match?("Azure Blob Storage documentation").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # digitalocean-token
  # ---------------------------------------------------------------------------
  describe "digitalocean-token" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "digitalocean-token.yaml"))

    it "matches DIGITALOCEAN_TOKEN keyword" do
      rule.match?("DIGITALOCEAN" + "_TOKEN=something").should be_true
    end

    it "matches dop_v1_ personal access token regex" do
      rule.match?(FakeSecrets.digitalocean_token).should be_true
    end

    it "does not match dop_v1_ with too few characters" do
      rule.match?("dop" + "_v1_short").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("DigitalOcean provides droplets").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # shopify-token
  # ---------------------------------------------------------------------------
  describe "shopify-token" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "shopify-token.yaml"))

    it "matches SHOPIFY_TOKEN keyword" do
      rule.match?("SHOPIFY" + "_TOKEN=something").should be_true
    end

    it "matches shpat_ admin access token regex" do
      rule.match?(FakeSecrets.shopify_token).should be_true
    end

    it "does not match shpat_ with too few characters" do
      rule.match?("shp" + "at_short").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("Shopify powers online stores").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # telegram-bot-token
  # ---------------------------------------------------------------------------
  describe "telegram-bot-token" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "telegram-bot-token.yaml"))

    it "matches TELEGRAM_BOT_TOKEN keyword" do
      rule.match?("TELEGRAM" + "_BOT_TOKEN=something").should be_true
    end

    it "matches bot token regex" do
      rule.match?(FakeSecrets.telegram_bot_token).should be_true
    end

    it "does not match a host:port string" do
      rule.match?("server 8080:8443 listening").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("Telegram is a chat app").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # mongodb-connection-string
  # ---------------------------------------------------------------------------
  describe "mongodb-connection-string" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "mongodb-connection-string.yaml"))

    it "matches MONGODB_URI keyword" do
      rule.match?("MONGODB" + "_URI=something").should be_true
    end

    it "matches mongodb+srv:// connection string regex" do
      rule.match?(FakeSecrets.mongodb_srv_connection).should be_true
    end

    it "matches mongodb:// connection string regex" do
      rule.match?(FakeSecrets.mongodb_connection).should be_true
    end

    it "does not match mongodb:// without credentials" do
      rule.match?("mongo" + "db://localhost:27017/test").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("MongoDB is a document database").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # hashicorp-vault-token
  # ---------------------------------------------------------------------------
  describe "hashicorp-vault-token" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "hashicorp-vault-token.yaml"))

    it "matches VAULT_TOKEN keyword" do
      rule.match?("VAULT" + "_TOKEN=something").should be_true
    end

    it "matches hvs. service token regex" do
      rule.match?(FakeSecrets.vault_token).should be_true
    end

    it "does not match hvs. with too few characters" do
      rule.match?("hv" + "s.short").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("HashiCorp Vault stores secrets").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # google-oauth-client-secret
  # ---------------------------------------------------------------------------
  describe "google-oauth-client-secret" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "google-oauth-client-secret.yaml"))

    it "matches GOOGLE_CLIENT_SECRET keyword" do
      rule.match?("GOOGLE" + "_CLIENT_SECRET=something").should be_true
    end

    it "matches GOCSPX- client secret regex" do
      rule.match?(FakeSecrets.google_oauth_secret).should be_true
    end

    it "does not match GOCSPX- with too few characters" do
      rule.match?("GOC" + "SPX-short").should be_false
    end

    it "does not match unrelated text" do
      rule.match?("Google OAuth consent screen").should be_false
    end
  end

  # ---------------------------------------------------------------------------
  # Cross-rule: ensure no false positive overlap on benign strings
  # ---------------------------------------------------------------------------

  # ---------------------------------------------------------------------------
  # Additional formats
  # ---------------------------------------------------------------------------
  describe "jwt-token (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "jwt-token.yaml"))

    it "matches JWT" do
      rule.match?("ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c").should be_true
    end

    it "does not match JWT-like header only" do
      rule.match?("eyJhbGciOiJIUzI1NiJ9").should be_false
    end
  end

  describe "stripe-test-key (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "stripe-test-key.yaml"))

    it "matches sk_test key" do
      rule.match?("sk" + "_test_" + "a1B2c3D4e5F6g7H8i9J0k1L2").should be_true
    end

    it "does not match short sk_test" do
      rule.match?("sk" + "_test_" + "abc").should be_false
    end
  end

  describe "upstage-api-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "upstage-api-key.yaml"))

    it "matches a standalone Upstage API key" do
      rule.match?(FakeSecrets.upstage_key).should be_true
    end

    it "matches an Upstage API key in an environment variable" do
      rule.match?("UPSTAGE_API_KEY=#{FakeSecrets.upstage_key}").should be_true
    end

    it "matches an Upstage API key in an authorization header" do
      rule.match?("Authorization: Bearer #{FakeSecrets.upstage_key}").should be_true
    end

    it "does not match a short key" do
      rule.match?("up" + "_" + "A" * 28).should be_false
    end

    it "does not match a longer key" do
      rule.match?("up" + "_" + "A" * 30).should be_false
    end

    it "does not match an incorrect prefix" do
      rule.match?("sk" + "_" + "A" * 29).should be_false
    end

    it "does not match a placeholder" do
      rule.match?("UPSTAGE_API_KEY=your_api_key_here").should be_false
    end

    it "does not match a key-shaped part of a longer identifier" do
      rule.match?("prefix_#{FakeSecrets.upstage_key}").should be_false
      rule.match?("#{FakeSecrets.upstage_key}_suffix").should be_false
    end
  end

  describe "tosspayments-secret-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "tosspayments-secret-key.yaml"))

    it "matches a live secret key" do
      rule.match?(FakeSecrets.toss_sk_live).should be_true
    end

    it "matches a live secret key for the payment widget (gsk)" do
      rule.match?("const secretKey = '#{FakeSecrets.toss_gsk_live}';").should be_true
    end

    it "does not match test secret keys" do
      rule.match?(FakeSecrets.toss_sk_test).should be_false
      rule.match?(FakeSecrets.toss_gsk_test).should be_false
    end

    # Client keys are meant to be embedded in the browser.
    it "does not match live client keys" do
      rule.match?("live" + "_ck_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4").should be_false
      rule.match?("live" + "_gck_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6").should be_false
    end

    it "does not match a short value or a longer identifier ending in the prefix" do
      rule.match?("live" + "_sk_" + "abc").should be_false
      rule.match?("is_alive" + "_sk_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4").should be_false
    end

    it "does not match the prefix of a longer identifier" do
      rule.match?("#{FakeSecrets.toss_sk_live}_BACKUP").should be_false
    end
  end

  describe "tosspayments-test-key" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "tosspayments-test-key.yaml"))

    it "matches a test secret key" do
      rule.match?(FakeSecrets.toss_sk_test).should be_true
    end

    it "matches a test secret key for the payment widget (gsk)" do
      rule.match?(FakeSecrets.toss_gsk_test).should be_true
    end

    it "ignores shared documentation keys" do
      rule.match?(FakeSecrets.toss_gsk_docs).should be_false
      rule.match?("test" + "_sk_" + "docs_" + "a1B2" * 6).should be_false
    end

    it "does not match live secret keys" do
      rule.match?(FakeSecrets.toss_sk_live).should be_false
    end

    it "does not match test client keys" do
      rule.match?("test" + "_ck_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4").should be_false
      rule.match?("test" + "_gck_" + "docs_" + "a1B2c3D4e5F6g7H8i9J0k1L2").should be_false
    end

    it "does not match a short value" do
      rule.match?("test" + "_sk_" + "abc").should be_false
    end

    it "does not match the prefix of a longer identifier" do
      rule.match?("#{FakeSecrets.toss_gsk_test}_BACKUP").should be_false
    end
  end

  describe "stripe-webhook-secret (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "stripe-webhook-secret.yaml"))

    it "matches whsec secret" do
      rule.match?("wh" + "sec_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6").should be_true
    end

    it "does not match short whsec" do
      rule.match?("wh" + "sec_abc").should be_false
    end
  end

  describe "azure-ad-client-secret (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "azure-ad-client-secret.yaml"))

    it "matches client secret" do
      rule.match?("abc" + "8Q~" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456").should be_true
    end

    it "does not match tilde text" do
      rule.match?("use ~ for home").should be_false
    end
  end

  describe "azure-sas-token (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "azure-sas-token.yaml"))

    it "matches SAS URL" do
      rule.match?("https://acct.blob.core.windows.net/c?" + "sv=2021-06-08&ss=b&sp=r&se=2026-01-01&" + "sig=" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcd%3D").should be_true
    end

    it "does not match URL without sig" do
      rule.match?("https://acct.blob.core.windows.net/c?sv=2021-06-08&comp=list").should be_false
    end
  end

  describe "huggingface-token (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "huggingface-token.yaml"))

    it "matches hf token" do
      rule.match?("h" + "f_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ01234567").should be_true
    end

    it "does not match short hf_" do
      rule.match?("hf_model_name").should be_false
    end
  end

  describe "pypi-token (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "pypi-token.yaml"))

    it "matches pypi token" do
      rule.match?("py" + "pi-AgEIcHlwaS5vcmc" + "a" * 60).should be_true
    end

    it "does not match pypi word" do
      rule.match?("pip install pypi-server").should be_false
    end
  end

  describe "age-secret-key (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "age-secret-key.yaml"))

    it "matches age key 58" do
      rule.match?("AGE-SECRET" + "-KEY-1" + ("QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L" * 2)[0, 58]).should be_true
    end

    it "does not match age public key" do
      rule.match?("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p").should be_false
    end
  end

  describe "sentry-dsn (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "sentry-dsn.yaml"))

    it "matches DSN" do
      rule.match?("https://" + "0123456789abcdef0123456789abcdef" + "@o12345.ingest.sentry.io/12345").should be_true
    end

    it "does not match sentry docs URL" do
      rule.match?("https://docs.sentry.io/platforms/").should be_false
    end
  end

  describe "grafana-token (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "grafana-token.yaml"))

    it "matches glsa token" do
      rule.match?("gl" + "sa_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ012345" + "_0123abcd").should be_true
    end

    it "matches glc token" do
      rule.match?("gl" + "c_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789+/").should be_true
    end

    it "does not match glsa prefix only" do
      rule.match?("glsa_short").should be_false
    end
  end

  describe "atlassian-token (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "atlassian-token.yaml"))

    it "matches ATATT token" do
      rule.match?("ATA" + "TT3" + "xFfGF0" + "a" * 180).should be_true
    end

    it "does not match short ATATT" do
      rule.match?("ATATT3abc").should be_false
    end
  end

  describe "mailgun-api-key (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "mailgun-api-key.yaml"))

    it "matches mailgun key" do
      rule.match?("ke" + "y-" + "0123456789abcdef0123456789abcdef").should be_true
    end

    it "does not match primary-key text" do
      rule.match?("primary-key-0123456789abcdef0123456789abcdef0").should be_false
    end
  end

  describe "datadog-api-key (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "datadog-api-key.yaml"))

    it "matches DD_API_KEY" do
      rule.match?("DD_API" + "_KEY=" + "0123456789abcdef0123456789abcdef").should be_true
    end

    it "matches DD_APP_KEY" do
      rule.match?("DD_APP" + "_KEY: " + "0123456789abcdef0123456789abcdef01234567").should be_true
    end

    it "does not match env lookup" do
      rule.match?("api_key = os.environ[\"DD_API_KEY\"]").should be_false
    end
  end

  describe "discord-bot-token (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "discord-bot-token.yaml"))

    it "matches bot token" do
      rule.match?("M" + "TIzNDU2Nzg5MDEyMzQ1Njc4" + "." + "GaBcDe" + "." + "aBcDeFgHiJkLmNoPqRsTuVwXyZ01234").should be_true
    end

    it "does not match dotted version" do
      rule.match?("v1.2.3").should be_false
    end
  end

  describe "openai-api-key (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "openai-api-key.yaml"))

    it "matches svcacct key" do
      rule.match?("sk" + "-svcacct-" + "a" * 30 + "T3Blbk" + "FJ" + "b" * 30).should be_true
    end
  end

  describe "webhook-slack (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "webhook-slack.yaml"))

    it "matches workflow webhook" do
      rule.match?("https://hooks" + ".slack.com/workflows/" + "T01ABCDEFGH/A01ABCDEFGH/123456789012345678/" + "aBcDeFgHiJkLmNoPqRsTuVwX").should be_true
    end
  end

  describe "gitlab-token (formats)" do
    rule = Rule.from_file(File.join(SECRETS_DIR, "gitlab-token.yaml"))

    it "matches runner token" do
      rule.match?("gl" + "rt-" + "aBcDeFgHiJkLmNoPqRsT").should be_true
    end
  end

  describe "naver-clova-studio-api-key" do
    path = rule_path("naver-clova-studio-api-key.yaml")

    it "detects a key exported under the documented variable name" do
      File.file?(path).should be_true
      Rule.from_file(path).match?("export CLOVASTUDIO_API_KEY=\"#{FakeSecrets.clova_studio_api_key}\"").should be_true
    end

    it "detects an unquoted key with a trailing comment" do
      Rule.from_file(path).match?("CLOVASTUDIO_API_KEY=#{FakeSecrets.clova_studio_api_key} # configuration").should be_true
    end

    it "detects literal keys in source assignments and configuration mappings" do
      rule = Rule.from_file(path)
      rule.match?("const CLOVASTUDIO_API_KEY = '#{FakeSecrets.clova_studio_api_key}';").should be_true
      rule.match?(%({"CLOVASTUDIO_API_KEY": "#{FakeSecrets.clova_studio_api_key}"})).should be_true
      rule.match?("CLOVASTUDIO_API_KEY: #{FakeSecrets.clova_studio_api_key}").should be_true
    end

    it "detects the documented Bearer header in requests and source mappings" do
      rule = Rule.from_file(path)
      rule.match?("Authorization: Bearer #{FakeSecrets.clova_studio_api_key}").should be_true
      rule.match?(%({"authorization": "Bearer #{FakeSecrets.clova_studio_api_key}"})).should be_true
    end

    it "does not treat other header names as Authorization" do
      rule = Rule.from_file(path)
      rule.match?("Proxy-Authorization: Bearer #{FakeSecrets.clova_studio_api_key}").should be_false
      rule.match?(%({"X-Authorization": "Bearer #{FakeSecrets.clova_studio_api_key}"})).should be_false
    end

    it "ignores masked values and placeholders" do
      rule = Rule.from_file(path)
      rule.match?("CLOVASTUDIO_API_KEY=\"nv-************\"").should be_false
      rule.match?("CLOVASTUDIO_API_KEY='<CLOVA-STUDIO-API-KEY>'").should be_false
    end

    it "ignores the prefix without a token" do
      Rule.from_file(path).match?("CLOVASTUDIO_API_KEY=nv-").should be_false
    end

    it "ignores short example keys" do
      Rule.from_file(path).match?("CLOVASTUDIO_API_KEY=nv-test").should be_false
    end

    it "requires at least 20 token characters after the prefix" do
      rule = Rule.from_file(path)
      rule.match?("CLOVASTUDIO_API_KEY=nv-" + "A" * 19).should be_false
      rule.match?("CLOVASTUDIO_API_KEY=nv-" + "A" * 20).should be_true
    end

    it "ignores keys assigned to an unrelated variable" do
      Rule.from_file(path).match?("OTHER_API_KEY=#{FakeSecrets.clova_studio_api_key}").should be_false
    end

    it "ignores references, a similarly named variable and masked Bearer tokens" do
      rule = Rule.from_file(path)
      rule.match?(%({"CLOVASTUDIO_API_KEY": "${CLOVASTUDIO_API_KEY}"})).should be_false
      rule.match?("MY_CLOVASTUDIO_API_KEY=#{FakeSecrets.clova_studio_api_key}").should be_false
      rule.match?("Authorization: Bearer nv-************************").should be_false
      rule.match?("Authorization: Basic #{FakeSecrets.clova_studio_api_key}").should be_false
    end
  end

  describe "Cross-rule false positive checks" do
    all_rules = Dir.glob(File.join(SECRETS_DIR, "*.yaml")).map { |f| Rule.from_file(f) }

    benign_strings = [
      "Hello, world!",
      "function getData() { return fetch('/api/data'); }",
      "const x = 42;",
      "SELECT * FROM users WHERE active = true",
      "Lorem ipsum dolor sit amet, consectetur adipiscing elit.",
      "https://www.example.com/page?q=search",
      "git commit -m 'initial commit'",
      "npm install express",
      "docker run -p 8080:80 nginx",
      "The quick brown fox jumps over the lazy dog",
    ]

    benign_strings.each do |text|
      it "no rule matches benign text: #{text[0..49]}" do
        all_rules.each do |rule|
          rule.match?(text).should be_false, "Rule '#{rule.id}' unexpectedly matched: #{text}"
        end
      end
    end
  end

  # ---------------------------------------------------------------------------
  # Matchers-condition logic validation
  # ---------------------------------------------------------------------------
  describe "Matchers-condition semantics" do
    it "all current rules use 'or' condition at top level" do
      Dir.glob(File.join(SECRETS_DIR, "*.yaml")).each do |file|
        rule = Rule.from_file(file)
        rule.matchers_condition.should eq("or"), "Rule '#{rule.id}' expected 'or' condition"
      end
    end

    it "all current rules have category 'secret'" do
      Dir.glob(File.join(SECRETS_DIR, "*.yaml")).each do |file|
        rule = Rule.from_file(file)
        rule.category.should eq("secret"), "Rule '#{rule.id}' expected category 'secret'"
      end
    end

    it "all rules have at least one matcher" do
      Dir.glob(File.join(SECRETS_DIR, "*.yaml")).each do |file|
        rule = Rule.from_file(file)
        rule.matchers.size.should be > 0, "Rule '#{rule.id}' has no matchers"
      end
    end
  end

  # ---------------------------------------------------------------------------
  # Severity validation
  # ---------------------------------------------------------------------------
  describe "Severity values" do
    valid_severities = ["critical", "high", "medium", "low"]

    Dir.glob(File.join(SECRETS_DIR, "*.yaml")).each do |file|
      basename = File.basename(file)

      it "#{basename} has a valid severity level" do
        rule = Rule.from_file(file)
        valid_severities.should contain(rule.severity), "Rule '#{rule.id}' has invalid severity '#{rule.severity}'"
      end
    end
  end
end
