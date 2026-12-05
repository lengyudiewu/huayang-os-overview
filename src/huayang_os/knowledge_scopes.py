"""Pure scope validation; role labels never grant native access."""
from dataclasses import dataclass


SCOPE_FIELDS = frozenset(('default_search_knowledge_base_ids', 'mcp_knowledge_base_ids',
                          'research_knowledge_base_ids', 'profile_knowledge_base_ids'))


@dataclass(frozen=True)
class KnowledgeScopes:
    knowledge: frozenset
    sources: frozenset
    default_search: frozenset
    mcp: frozenset
    research: frozenset
    profiles: frozenset

    @classmethod
    def from_config(cls, config):
        # Lazy import avoids a circular dependency with the client error type.
        from .knowledge import KnowledgeError, identifier

        def ids(name, fallback=(), *, required=False):
            values = config.get(name, list(fallback))
            if not isinstance(values, list) or (required and not values):
                raise KnowledgeError(name + ' 须为明确的知识库列表')
            normalized = [identifier(value) for value in values]
            if len(normalized) != len(set(normalized)):
                raise KnowledgeError(name + ' 不能包含重复知识库')
            return frozenset(normalized)

        knowledge = ids('knowledge_base_ids', required=True)
        sources = ids('source_knowledge_base_ids')
        default = ids('default_search_knowledge_base_ids', knowledge, required=True)
        mcp = ids('mcp_knowledge_base_ids', knowledge, required=True)
        research = ids('research_knowledge_base_ids')
        profiles = ids('profile_knowledge_base_ids')
        if knowledge & sources:
            raise KnowledgeError('来源库与正式知识库不能重叠')
        if not default <= knowledge or not mcp <= knowledge or not research <= knowledge:
            raise KnowledgeError('默认检索、MCP和研究范围必须属于已允许知识库')
        if research & default:
            raise KnowledgeError('研究参考库不能进入默认工作检索')
        if profiles & (knowledge | sources):
            raise KnowledgeError('人物入口标识不授予读取权限，不能混入当前允许范围')
        return cls(knowledge, sources, default, mcp, research, profiles)

    def public(self):
        return {'knowledge_base_ids': sorted(self.knowledge),
                'source_knowledge_base_ids': sorted(self.sources),
                'default_search_knowledge_base_ids': sorted(self.default_search),
                'mcp_knowledge_base_ids': sorted(self.mcp),
                'research_knowledge_base_ids': sorted(self.research),
                'profile_knowledge_base_ids': sorted(self.profiles),
                'profiles_access_enabled': False}
