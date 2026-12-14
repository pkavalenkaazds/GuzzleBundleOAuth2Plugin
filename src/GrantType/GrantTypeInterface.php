<?php

namespace Gregurco\Bundle\GuzzleBundleOAuth2Plugin\GrantType;

use Gregurco\Bundle\GuzzleBundleOAuth2Plugin\AccessToken;

interface GrantTypeInterface
{
    /**
     * @return AccessToken
     */
    public function getToken();

    /**
     * @param string $name
     *
     * @return mixed|null
     */
    public function getConfigByName($name);

    /**
     * @return array
     */
    public function getConfig();
}
