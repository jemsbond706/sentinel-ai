// Only the parts Nazar draws with, loaded on demand: pages without a chart never download the library.
import { BarChart, GaugeChart, HeatmapChart, LineChart, PieChart, SankeyChart, TreemapChart } from "echarts/charts";
import { AriaComponent, DataZoomComponent, GridComponent, LegendComponent, MarkLineComponent, ToolboxComponent, TooltipComponent, VisualMapComponent } from "echarts/components";
import { connect, init, use as register } from "echarts/core";
import { CanvasRenderer } from "echarts/renderers";

register([BarChart, GaugeChart, HeatmapChart, LineChart, PieChart, SankeyChart, TreemapChart, AriaComponent, DataZoomComponent, GridComponent,
  LegendComponent, MarkLineComponent, ToolboxComponent, TooltipComponent, VisualMapComponent, CanvasRenderer]);

export { connect, init };
export type { EChartsType } from "echarts/core";
