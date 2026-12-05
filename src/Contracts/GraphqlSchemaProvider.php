<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Data\RequestContext;
use GraphQL\Type\Schema;

interface GraphqlSchemaProvider
{
    /** Supply a trusted schema and bounded pure complexity functions; never execute resolvers. */
    public function schema(RequestContext $context): Schema;
}
