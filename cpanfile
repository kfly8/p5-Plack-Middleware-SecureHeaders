requires 'perl', '5.024000';
requires 'HTTP::SecureHeaders';

on 'configure' => sub {
    requires 'Module::Build::Tiny', '0.035';
};

on 'test' => sub {
    requires 'Test::More', '0.98';
    requires 'Plack::Test';
};

