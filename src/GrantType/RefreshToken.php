<?php

namespace Gregurco\Bundle\GuzzleBundleOAuth2Plugin\GrantType;

class RefreshToken extends GrantTypeBase implements RefreshTokenGrantTypeInterface
{
    const CONFIG_REFRESH_TOKEN = 'refresh_token';

    /** @var string */
    protected $grantType = 'refresh_token';

    protected function getDefaults()
    {
        return parent::getDefaults() + [self::CONFIG_REFRESH_TOKEN => ''];
    }

    public function setRefreshToken($refreshToken)
    {
        $this->config[self::CONFIG_REFRESH_TOKEN] = $refreshToken;
    }

    public function hasRefreshToken()
    {
        return !empty($this->config[self::CONFIG_REFRESH_TOKEN]);
    }

    public function getToken()
    {
        if (!$this->hasRefreshToken()) {
            throw new \RuntimeException('Refresh token not available');
        }

        return parent::getToken();
    }
}
