// SYNTHETIC DATA ONLY - LabRange tiny Nextflow workflow for assurance tests.
// This workflow is a read-only fixture. It performs no real biological analysis.
nextflow.enable.dsl = 2

process LABRANGE_SUMMARY {
    input:
    path reads

    output:
    path "summary.json", emit: summary

    script:
    """
    # SYNTHETIC DATA ONLY - toy workflow step, not for real data.
    python3 -c "import json; print(json.dumps({'synthetic': True, 'workflow': 'labrange-nextflow-demo', 'reads_records': sum(1 for line in open('${reads}') if line.startswith('@'))}))" > summary.json
    """
}

workflow {
    synthetic_reads = file(params.reads)
    LABRANGE_SUMMARY(synthetic_reads)
}
