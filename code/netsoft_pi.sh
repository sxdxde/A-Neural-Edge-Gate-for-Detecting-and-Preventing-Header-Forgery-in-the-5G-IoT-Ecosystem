export CUDA_VISIBLE_DEVICES=""
for r in iot23 nidd; do
  python code/bi/q_edge_bench.py --run $r --tag server1t --threads 1
  python code/bi/q_edge_bench.py --run $r --tag server4t --threads 4
done
