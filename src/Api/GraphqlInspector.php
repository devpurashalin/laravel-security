<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Api;

use DevpuraShalin\Security\Contracts\GraphqlSchemaProvider;
use DevpuraShalin\Security\Data\RequestContext;
use GraphQL\Error\Error;
use GraphQL\Language\AST\FieldNode;
use GraphQL\Language\AST\FragmentDefinitionNode;
use GraphQL\Language\AST\FragmentSpreadNode;
use GraphQL\Language\AST\OperationDefinitionNode;
use GraphQL\Language\AST\SelectionSetNode;
use GraphQL\Language\Parser;
use GraphQL\Validator\DocumentValidator;
use GraphQL\Validator\Rules\QueryComplexity;
use GraphQL\Validator\Rules\QueryDepth;

final class GraphqlInspector
{
    public function valid(RequestContext $context, string $query, array $variables, array $limits): bool
    {
        try {
            $document = Parser::parse($query, ['maxTokens' => $limits['max_tokens'], 'recursionLimit' => 64]);
            $fragments = [];
            $operations = [];
            foreach ($document->definitions as $definition) {
                if ($definition instanceof FragmentDefinitionNode) {
                    if (isset($fragments[$definition->name->value])) {
                        return false;
                    }
                    $fragments[$definition->name->value] = $definition;
                } elseif ($definition instanceof OperationDefinitionNode) {
                    $operations[] = $definition;
                } else {
                    return false;
                }
            }
            if ($operations === []) {
                return false;
            }
            $budget = $limits['max_complexity'];
            foreach ($operations as $operation) {
                if (! $this->walk($operation->selectionSet, $fragments, [], 0, $limits['max_depth'], $budget)) {
                    return false;
                }
            }
            if (app()->bound(GraphqlSchemaProvider::class)) {
                $complexity = new QueryComplexity($limits['max_complexity']);
                $complexity->setRawVariableValues($variables);
                $complexity->setMaxCoercionErrors(1);
                $rules = array_merge(DocumentValidator::allRules(), [new QueryDepth($limits['max_depth']), $complexity]);

                return DocumentValidator::validate(app(GraphqlSchemaProvider::class)->schema($context), $document, $rules, null, ['maxErrors' => 1]) === [];
            }

            return true;
        } catch (Error) {
            return false;
        }
    }

    private function walk(SelectionSetNode $set, array $fragments, array $seen, int $depth, int $maxDepth, int &$budget): bool
    {
        foreach ($set->selections as $selection) {
            if (--$budget < 0) {
                return false;
            }
            if ($selection instanceof FragmentSpreadNode) {
                $name = $selection->name->value;
                if (isset($seen[$name]) || ! isset($fragments[$name]) || ! $this->walk($fragments[$name]->selectionSet, $fragments, $seen + [$name => true], $depth, $maxDepth, $budget)) {
                    return false;
                }
            } else {
                $nextDepth = $depth + ($selection instanceof FieldNode ? 1 : 0);
                if ($nextDepth > $maxDepth || ($selection->selectionSet !== null && ! $this->walk($selection->selectionSet, $fragments, $seen, $nextDepth, $maxDepth, $budget))) {
                    return false;
                }
            }
        }

        return true;
    }
}
