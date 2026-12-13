module mms;

# Suricata starts Read and Write Data at BER depth 4 and descends to depth 16.
const data_tree_max_depth: count = 12;

type DataTreeBudget: record {
    remaining: count &default=4096;
    truncations: count &default=0;
};

# Scalars have an empty kind. Container children carry their original indices.
type DataTreeProjection: function(data: Data, kind: string, children: vector of any, truncated: bool): any;

function visit_data_tree(data: Data, project: DataTreeProjection, budget: DataTreeBudget, depth: count): any {
    --budget$remaining;
    local children: vector of any;
    if (!data?$array && !data?$structure)
        return project(data, "", children, F);

    # Each ancestor observes omissions anywhere in its own subtree.
    local before = budget$truncations;
    if (data?$incomplete_children && data$incomplete_children)
        ++budget$truncations;
    if (depth > data_tree_max_depth)
        ++budget$truncations;
    else {
        local elements = data?$array ? data$array : data$structure;
        for (i in elements) {
            if (budget$remaining == 0) {
                ++budget$truncations;
                break;
            }
            children[i] = visit_data_tree(elements[i], project, budget, depth + 1);
        }
    }
    return project(data, data?$array ? "array" : "structure", children, budget$truncations > before);
}

function project_data_tree(data: Data, project: DataTreeProjection): any {
    local budget: DataTreeBudget;
    return visit_data_tree(data, project, budget, 0);
}
