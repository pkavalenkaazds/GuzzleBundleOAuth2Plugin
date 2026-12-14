<?php

namespace Gregurco\Bundle\GuzzleBundleOAuth2Plugin\GrantType;

class PasswordCredentials extends GrantTypeBase
{
    const CONFIG_USERNAME = 'username';
    const CONFIG_PASSWORD = 'password';

    protected $grantType = 'password';

    protected function getRequired()
    {
        return array_merge(parent::getRequired(), [self::CONFIG_USERNAME => '', self::CONFIG_PASSWORD => '']);
    }
}
